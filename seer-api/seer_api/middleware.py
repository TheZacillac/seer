"""Request logging, body-size, and observability middleware."""

from __future__ import annotations

import contextlib
import logging
import re
import time
import uuid
from collections import defaultdict

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp, Receive, Scope, Send

# Default 64KB body cap — big enough for a bulk request of 100 domains
# (each bounded at 253 chars) with a bit of headroom, small enough to
# block the DoS vector where a 10MB JSON blob blocks the event loop
# while the parser chews through it.
DEFAULT_MAX_BODY_BYTES = 64 * 1024


class _BodyTooLarge(Exception):
    """Raised from the wrapped ``receive`` once the body passes the cap."""


class MaxBodySizeMiddleware:
    """Reject any request whose body exceeds ``max_bytes`` with 413.

    Two layers of enforcement:

    1. ``Content-Length`` header — if present and over the cap, reject
       before reading the body at all. Fast-path for clients that
       advertise their size honestly.
    2. Streaming byte-count — chunked requests and clients that lie
       about Content-Length are handled by wrapping ``receive``: the read
       that crosses ``max_bytes`` fails, so the handler never runs.

    Implemented as a bare ASGI middleware (not
    ``BaseHTTPMiddleware``) because we need to short-circuit the
    response before the request body is buffered (M6).
    """

    def __init__(self, app: ASGIApp, max_bytes: int = DEFAULT_MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Fast path: honest Content-Length header.
        headers = dict(scope.get("headers") or [])
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                if int(content_length) > self.max_bytes:
                    await self._send_too_large(send)
                    return
            except ValueError:
                # Malformed Content-Length — let Starlette reject it.
                pass

        # Streaming path: count bytes as we read. Past the cap, the read
        # fails with `_BodyTooLarge` — the app never sees a (truncated) body,
        # so no handler runs on one — and the response is a 413.
        total = 0
        over_limit = False

        async def receive_wrapper() -> dict:
            nonlocal total, over_limit
            message = await receive()
            if message.get("type") == "http.request":
                total += len(message.get("body") or b"")
                if total > self.max_bytes:
                    over_limit = True
                    raise _BodyTooLarge
            return message

        sent_response = False

        async def send_wrapper(message: dict) -> None:
            # FastAPI turns a failed body read into its own 400 response
            # before any endpoint runs; replace whatever the app answers
            # after an overflow with the 413.
            nonlocal sent_response
            if sent_response:
                return
            if over_limit:
                sent_response = True
                await self._send_too_large(send)
                return
            await send(message)

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except _BodyTooLarge:
            # A raw ASGI app (e.g. /mcp) lets the read failure propagate.
            pass
        finally:
            if over_limit and not sent_response:
                sent_response = True
                # Best-effort: if the ASGI server has already given up,
                # don't mask the original failure.
                with contextlib.suppress(Exception):
                    await self._send_too_large(send)

    @staticmethod
    async def _send_too_large(send: Send) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": b'{"detail":"request body too large"}',
            }
        )

try:
    from arcanum._logging import set_correlation_id
except ImportError:
    def set_correlation_id(cid=None):
        return cid or uuid.uuid4().hex[:16]

logger = logging.getLogger("seer_api")


# Hard cap on the number of distinct endpoint keys retained, as defense in
# depth behind the route-template keying. Bounds the dict (and the `/metrics`
# body) even if a high-cardinality label ever reaches `record` (issue #46).
_MAX_ENDPOINT_KEYS = 256


def _route_label(request: Request) -> str:
    """Return the matched route's path *template* (e.g. ``/lookup/{domain}``)
    rather than the concrete path (``/lookup/example.com``), so all values of a
    path parameter collapse to one bounded key. Unmatched paths (404s) carry no
    route in scope and are bucketed under a single fixed label so an attacker
    cannot grow the metrics dict with arbitrary paths (issue #46).
    """
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if not isinstance(template, str) or not template:
        return "<unmatched>"

    # As of FastAPI 0.141 a route reached through `include_router(prefix=...)`
    # reports its template WITHOUT the mount prefix — `/info/{domain}` arrives
    # as `/{domain}` — and neither `root_path` nor the scope's router carries
    # the prefix back. Left alone that silently MERGES distinct endpoints:
    # /info/{domain}, /availability/{domain}, /posture/{domain} and friends all
    # become one `/{domain}` bucket, which makes the per-endpoint breakdown in
    # /metrics wrong rather than merely coarse.
    #
    # Recover the prefix from the request itself: substituting the matched path
    # params back into the template reproduces the tail of the concrete path,
    # so whatever precedes that tail is the mount prefix. On older FastAPI the
    # template is already absolute, the tail is the whole path, and the prefix
    # is empty — so this is a no-op there rather than a version fork.
    params = request.scope.get("path_params") or {}
    concrete = request.scope.get("path") or ""
    # A parameterless route (`/bulk`, `/`) loses its prefix too, so this runs
    # with or without params: `rendered` is then just the template.
    if concrete:
        rendered = template
        for key, value in params.items():
            rendered = rendered.replace(f"{{{key}}}", str(value))
        if concrete.endswith(rendered):
            prefix = concrete[: -len(rendered)]
            # Guard against a pathological substitution producing something
            # that isn't a real prefix (e.g. a param value containing a slash).
            if prefix.startswith("/") or prefix == "":
                return f"{prefix}{template}"
    return template


class RequestMetrics:
    """Request metrics collector.

    Safe for single-threaded async use (uvicorn default). For multi-worker
    deployments each worker maintains its own counters; use an external
    metrics backend (Prometheus, StatsD) for aggregated metrics.
    """

    def __init__(self):
        self._total_requests = 0
        self._total_errors = 0
        self._status_counts: dict[int, int] = defaultdict(int)
        self._endpoint_counts: dict[str, int] = defaultdict(int)
        self._total_latency_ms = 0.0

    def record(self, path: str, status_code: int, latency_ms: float):
        # MUST be called only from the event-loop thread (the logging
        # middleware's dispatch). The counters below are non-atomic, so calling
        # this from a worker thread (e.g. inside a run_in_executor callback)
        # would race and silently lose increments — keep metric recording on the
        # loop thread.
        self._total_requests += 1
        self._status_counts[status_code] += 1
        # Bound the key set: count known keys, otherwise bucket under "<other>"
        # so a flood of distinct labels can't grow the dict without bound.
        if path in self._endpoint_counts or len(self._endpoint_counts) < _MAX_ENDPOINT_KEYS:
            self._endpoint_counts[path] += 1
        else:
            self._endpoint_counts["<other>"] += 1
        self._total_latency_ms += latency_ms
        if status_code >= 400:
            self._total_errors += 1

    def snapshot(self) -> dict:
        avg_latency = (
            self._total_latency_ms / self._total_requests
            if self._total_requests > 0
            else 0
        )
        return {
            "total_requests": self._total_requests,
            "total_errors": self._total_errors,
            "avg_latency_ms": round(avg_latency, 2),
            "status_codes": dict(self._status_counts),
            "endpoints": dict(self._endpoint_counts),
        }


# Global metrics instance
metrics = RequestMetrics()


def _log_safe(text: str) -> str:
    """``text`` with control characters removed, for one log line: a request
    path keeps bytes such as ESC that would otherwise reach the log raw."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", text)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Middleware that logs requests with timing and adds request IDs."""

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        # Sanitize X-Correlation-ID: strip non-printable/control characters
        # (prevents log injection via embedded CR/LF) and cap length.
        raw = request.headers.get("X-Correlation-ID", "")
        request_id = re.sub(r"[^\x21-\x7E]", "", raw)[:64] or uuid.uuid4().hex[:8]
        set_correlation_id(request_id)
        start_time = time.monotonic()

        # Add request ID to state for downstream use
        request.state.request_id = request_id

        try:
            response = await call_next(request)
        except Exception:
            latency_ms = (time.monotonic() - start_time) * 1000
            metrics.record(_route_label(request), 500, latency_ms)
            logger.exception(
                "request_id=%s method=%s path=%s status=500 latency_ms=%.1f",
                request_id,
                request.method,
                _log_safe(request.url.path),
                latency_ms,
            )
            raise

        latency_ms = (time.monotonic() - start_time) * 1000
        metrics.record(_route_label(request), response.status_code, latency_ms)

        # Add request ID to response headers
        response.headers["X-Request-ID"] = request_id

        # Log at appropriate level
        log_level = logging.WARNING if response.status_code >= 400 else logging.INFO
        logger.log(
            log_level,
            "request_id=%s method=%s path=%s status=%d latency_ms=%.1f",
            request_id,
            request.method,
            _log_safe(request.url.path),
            response.status_code,
            latency_ms,
        )

        return response
