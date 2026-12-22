"""FastAPI application for Seer domain utilities."""

import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from slowapi.errors import RateLimitExceeded
from starlette.routing import Route

from . import __version__
from ._env import env_int, rate_limit_storage_uri
from .guards import _api_key, _csv_env, _is_loopback_host, auth_middleware
from .limiting import limiter
from .mcp.server import mcp as mcp_server
from .middleware import MaxBodySizeMiddleware, RequestLoggingMiddleware, metrics
from .routers import dns, intel, lookup, propagation, rdap, ssl, status, tld, whois

# Configure structured logging via the unified Arcanum logging module.
try:
    from arcanum._logging import configure_logging
    configure_logging("seer-api")
except ImportError:
    # Fallback if arcanum is not installed.
    log_level = os.environ.get("ARCANUM_LOG_LEVEL",
                               os.environ.get("SEER_LOG_LEVEL", "INFO")).upper()
    logging.basicConfig(level=getattr(logging, log_level, logging.INFO))

log = logging.getLogger(__name__)

# Optional bearer-token auth. When SEER_API_KEY is set, every request must
# carry `Authorization: Bearer <key>` (except /health, which is always open).
# Docs endpoints (/docs, /redoc, /openapi.json) are gated behind
# SEER_DOCS_ENABLED; when enabled they are also exempted from auth so the
# interactive UIs remain usable for operators.
#
# `DOCS_ENABLED` is read at import time because it gates `docs_url=` /
# `redoc_url=` / `openapi_url=` on the FastAPI() constructor; those args
# can't change at runtime. `SEER_API_KEY`, by contrast, is consulted on
# every request via `auth_middleware` so tests and rotating-secret deploys
# don't need an import reload to pick up changes.
DOCS_ENABLED = os.environ.get("SEER_DOCS_ENABLED", "").lower() in ("1", "true", "yes")
_AUTH_EXEMPT_PATHS: frozenset[str] = (
    frozenset({"/health", "/docs", "/openapi.json", "/redoc"})
    if DOCS_ENABLED
    else frozenset({"/health"})
)


def _build_mcp_session_manager() -> StreamableHTTPSessionManager:
    """Construct the Streamable HTTP MCP session manager.

    Built fresh per lifespan entry — ``StreamableHTTPSessionManager.run()``
    refuses to re-enter on the same instance, so a long-lived module-level
    singleton would break uvicorn restarts and TestClient re-use.

    Runs in stateless mode so it can scale across uvicorn workers without a
    shared session store. The SDK's DNS-rebinding protection is enabled only
    when ``SEER_MCP_ALLOWED_HOSTS`` names at least one host: with it on, the
    SDK rejects every ``Host`` not in ``allowed_hosts`` — so enabling it with
    an empty host list (``SEER_MCP_ALLOWED_ORIGINS`` alone) answered every
    /mcp request with 421. ``SEER_MCP_ALLOWED_ORIGINS`` is passed along when
    hosts are set; when it is set on its own, ``auth_middleware`` enforces it
    as the Origin allowlist instead (see ``_mcp_origin_blocked``).
    """
    allowed_hosts = _csv_env("SEER_MCP_ALLOWED_HOSTS")
    if allowed_hosts:
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
            allowed_origins=_csv_env("SEER_MCP_ALLOWED_ORIGINS"),
        )
    else:
        security = None
    return StreamableHTTPSessionManager(
        app=mcp_server,
        stateless=True,
        json_response=False,
        security_settings=security,
    )


class _McpAsgiApp:
    """ASGI3 callable that delegates to the active MCP session manager.

    Defined as a class (not a plain function) so Starlette's ``Route``
    treats it as a raw ASGI app instead of wrapping it as a request /
    response endpoint — which lets the session manager own the SSE stream.

    Holds the manager via a mutable attribute so the lifespan can swap in a
    fresh instance on each entry (the SDK forbids re-entering ``run()`` on
    the same instance) without rebuilding the route table.
    """

    def __init__(self) -> None:
        self.manager: StreamableHTTPSessionManager | None = None

    async def __call__(self, scope, receive, send) -> None:
        if self.manager is None:
            raise RuntimeError("MCP session manager not started; lifespan did not run")
        await self.manager.handle_request(scope, receive, send)


_mcp_asgi_app = _McpAsgiApp()


def _is_memory_storage(storage_uri: str) -> bool:
    """Whether ``storage_uri`` selects the per-process in-memory store.

    ``limits`` picks the backend by URL scheme, so ``MEMORY://``,
    ``memory://x``, ``async+memory://`` and a value with stray whitespace all
    mean the same store as ``memory://``.
    """
    scheme = storage_uri.strip().partition("://")[0].lower()
    return scheme.rpartition("+")[2] == "memory"


def _rate_limit_handler(request: Request, exc: RateLimitExceeded):
    """429 for the API's own limit, in the ``{"detail": …}`` shape every
    other error uses, with ``Retry-After`` (slowapi's stock handler answers
    ``{"error": …}`` and no header)."""
    response = JSONResponse(
        {"detail": f"Rate limit exceeded: {exc.detail}"}, status_code=429
    )
    current = getattr(request.state, "view_rate_limit", None)
    if current is not None:
        item, args = current
        reset_at = limiter.limiter.get_window_stats(item, *args)[0]
        response.headers["Retry-After"] = str(max(1, int(reset_at - time.time()) + 1))
    return response


def _validation_error_handler(request: Request, exc: RequestValidationError):
    """422 for a body that fails validation, without echoing the input.

    FastAPI's default handler includes the offending value, which Starlette
    cannot encode when it is NaN, Infinity or a lone surrogate — turning a
    client error into a 500 with a traceback.
    """
    detail = [
        {"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")}
        for e in exc.errors()
    ]
    return JSONResponse({"detail": detail}, status_code=422)


# REST rate limits are the per-route `@limiter.limit(...)` decorators (limiter
# built in limiting.py); SEER_RATE_LIMIT (default "30/minute") applies to the
# raw /mcp route only, via `_mcp_rate_ok` above.

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Fail-closed startup checks.

    Refuses to start when the combination of settings would create an obvious
    footgun deployment:
      * Non-loopback bind without SEER_API_KEY would expose the API publicly
        with no auth. We hard-fail rather than log a warning (C6).
      * Multi-worker deployment with the default in-memory rate-limit store
        would silently multiply the effective rate limit by the worker count.
        We hard-fail to force operators to configure a shared store (H10).
    """
    # H10: in-memory rate limit with multiple workers is per-worker and
    # therefore bypassable by rotating through workers. Refuse to start.
    #
    # Only a worker count in the environment is visible here. A count passed
    # as `uvicorn --workers N`, `gunicorn -w N` or `uvicorn.run(workers=N)`
    # never reaches the worker processes, and nothing a worker can inspect
    # tells it how many siblings it has (uvicorn spawns them with
    # multiprocessing, as it does its single --reload worker; gunicorn forks),
    # so those deployments are not caught. Documented in the READMEs rather
    # than guessed at from argv or the process tree.
    storage_uri = rate_limit_storage_uri()
    # WEB_CONCURRENCY wins; UVICORN_WORKERS is the fallback; default 1. A
    # non-integer (e.g. the PaaS convention WEB_CONCURRENCY=auto) raises a clear
    # RuntimeError here instead of an opaque ValueError traceback (issue #50).
    # UVICORN_WORKERS is parsed only when it is actually the fallback: passing
    # `env_int("UVICORN_WORKERS", ...)` as WEB_CONCURRENCY's default evaluated
    # it eagerly, so `WEB_CONCURRENCY=1 UVICORN_WORKERS=auto` refused to start
    # over a variable that was being overridden anyway.
    if (os.environ.get("WEB_CONCURRENCY") or "").strip():
        workers = env_int("WEB_CONCURRENCY", 1, min_value=1)
    else:
        workers = env_int("UVICORN_WORKERS", 1, min_value=1)
    if workers > 1 and _is_memory_storage(storage_uri):
        log.error(
            "Multi-worker deployment (WEB_CONCURRENCY=%d) requires "
            "SEER_RATE_LIMIT_STORAGE (e.g. redis://host:6379). Refusing to "
            "start with an in-memory limiter that would be bypassed "
            "per-worker.",
            workers,
        )
        raise RuntimeError(
            "refusing to start: multi-worker deployment requires "
            "SEER_RATE_LIMIT_STORAGE"
        )

    # C6: bound to a non-loopback interface without any API key is an open
    # proxy. Hard-fail rather than warn. The key is read from the environment
    # here (not a module-level constant) so a deploy that sets it just before
    # startup is honoured, and a blank placeholder still trips the guard.
    host = os.environ.get("SEER_HOST", "127.0.0.1")
    if not _is_loopback_host(host) and not _api_key():
        log.error(
            "seer-api is bound to %s with no SEER_API_KEY set. Refusing to "
            "start. Set SEER_API_KEY or SEER_HOST=127.0.0.1.",
            host,
        )
        raise RuntimeError("refusing to start: public bind without auth")

    # Streamable HTTP MCP transport needs its own task group to manage
    # per-request transports. Build a fresh session manager per lifespan
    # entry — the SDK forbids re-running an instance — and expose it to
    # the mounted ASGI handler for the duration of the run.
    manager = _build_mcp_session_manager()
    _mcp_asgi_app.manager = manager
    try:
        async with manager.run():
            log.info("MCP Streamable HTTP transport mounted at /mcp (stateless)")
            yield
    finally:
        _mcp_asgi_app.manager = None


app = FastAPI(
    title="Seer API",
    description="Domain name helper API - WHOIS, RDAP, DNS lookups, and propagation checking",
    version=__version__,
    docs_url="/docs" if DOCS_ENABLED else None,
    redoc_url="/redoc" if DOCS_ENABLED else None,
    openapi_url="/openapi.json" if DOCS_ENABLED else None,
    lifespan=lifespan,
)

# Add rate limiter to app state and exception handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_handler)
app.add_exception_handler(RequestValidationError, _validation_error_handler)

# Body size cap — reject oversized payloads with 413 before they hit
# any router. Default 64KB is generous for a 100-domain bulk request
# (see middleware.DEFAULT_MAX_BODY_BYTES). M6.
#
# RequestLoggingMiddleware is intentionally registered LATER (just before
# CORS) so it wraps both this body-size cap and auth_middleware. Starlette
# runs the most-recently-added middleware first, so registering logging here
# (innermost) would let the 413/401/403/429 short-circuits from the outer
# middlewares bypass it — they would never be logged or counted in /metrics.
app.add_middleware(MaxBodySizeMiddleware, max_bytes=64 * 1024)


# Auth and the loopback / Host / Origin guards: see guards.py.
app.middleware("http")(auth_middleware(_AUTH_EXEMPT_PATHS))


# CORS middleware - configure allowed origins via SEER_CORS_ORIGINS env var,
# a comma-separated list, e.g.
# SEER_CORS_ORIGINS="https://example.com,https://app.example.com". Unset, no
# CORS headers are sent at all: browsers then keep other sites' pages from
# reading responses, and `_origin_blocked` refuses their requests outright in
# the unauthenticated posture.
#
# Registered LAST so it is the OUTERMOST middleware, wrapping both
# auth_middleware and MaxBodySizeMiddleware. This matters because Starlette
# runs the most-recently-added middleware first: CORSMiddleware therefore
# attaches `Access-Control-Allow-Origin` to the short-circuit error
# responses (401 from auth, 413 from the body-size cap) for allowed
# origins, instead of those errors arriving at the browser opaque. Auth
# still runs before any route handler — CORS only adds response headers and
# answers preflight; it does not bypass downstream middleware for real
# requests.
# Empty entries are dropped, so `SEER_CORS_ORIGINS=",,"` and trailing commas
# mean "unset" instead of a list of empty strings that CORSMiddleware silently
# never matches.
allowed_origins = _csv_env("SEER_CORS_ORIGINS")
# `Access-Control-Allow-Origin: *` with `allow_credentials=True` is a CORS spec
# violation — browsers reject it and Starlette raises a ValueError on first
# preflight. Catch the misconfig at startup so the operator gets a clear
# message instead of an opaque 500 later.
if "*" in allowed_origins:
    raise RuntimeError(
        "SEER_CORS_ORIGINS cannot contain '*' (credentials would be exposed to "
        "any origin). List explicit origins."
    )

# Request logging / metrics middleware. Registered here — AFTER
# auth_middleware and MaxBodySizeMiddleware, but BEFORE CORS below — so it
# wraps the auth + body-size + /mcp-guard logic. Starlette runs the
# most-recently-added middleware first, so this becomes the OUTERMOST
# application middleware just inside CORS. The resolved order is therefore:
#
#   CORS -> RequestLogging -> auth -> body-size -> route
#
# which means the short-circuit rejections that never reach a route handler
# — the 401 from auth, the 413 from the body-size cap, and the /mcp 403/429
# guards — all flow back out through RequestLogging and are logged + counted
# in /metrics (previously they were registered innermost and were silently
# unobservable). CORS stays outermost so it can annotate those error
# responses with Access-Control-Allow-Origin headers.
app.add_middleware(RequestLoggingMiddleware)

if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Include routers
app.include_router(lookup.router, prefix="/lookup", tags=["Lookup"])
app.include_router(whois.router, prefix="/whois", tags=["WHOIS"])
app.include_router(rdap.router, prefix="/rdap", tags=["RDAP"])
app.include_router(dns.router, prefix="/dns", tags=["DNS"])
app.include_router(propagation.router, prefix="/propagation", tags=["Propagation"])
app.include_router(status.router, prefix="/status", tags=["Status"])
app.include_router(ssl.router, prefix="/ssl", tags=["SSL"])
app.include_router(intel.availability_router, prefix="/availability", tags=["Availability"])
app.include_router(intel.info_router, prefix="/info", tags=["Info"])
app.include_router(intel.subdomains_router, prefix="/subdomains", tags=["Subdomains"])
app.include_router(intel.dnssec_router, prefix="/dnssec", tags=["DNSSEC"])
app.include_router(intel.delegation_router, prefix="/delegation", tags=["Delegation"])
app.include_router(intel.diff_router, prefix="/diff", tags=["Diff"])
app.include_router(intel.caa_router, prefix="/caa", tags=["CAA"])
app.include_router(intel.blocklist_router, prefix="/blocklist", tags=["Blocklist"])
app.include_router(intel.routing_router, prefix="/routing", tags=["Routing"])
app.include_router(intel.abuse_router, prefix="/abuse", tags=["Abuse"])
app.include_router(intel.parked_router, prefix="/parked", tags=["Parked"])
app.include_router(intel.stack_router, prefix="/stack", tags=["Stack"])
app.include_router(intel.svcb_router, prefix="/svcb", tags=["HTTPS service"])
app.include_router(intel.posture_router, prefix="/posture", tags=["Posture"])
app.include_router(intel.headers_router, prefix="/headers", tags=["Headers"])
app.include_router(intel.audit_router, prefix="/audit", tags=["Audit"])
app.include_router(intel.takeover_router, prefix="/takeover", tags=["Takeover"])
app.include_router(intel.confusables_router, prefix="/confusables", tags=["Confusables"])
app.include_router(tld.router, prefix="/tld", tags=["TLD"])

# MCP Streamable HTTP transport. Registered as a Starlette Route (not
# FastAPI mount) so the session manager owns the full request lifecycle,
# including SSE streaming for tools/call responses, with no /mcp -> /mcp/
# redirect. Auth, body-size cap, and request logging wrap it transparently
# via the middleware stack.
app.router.routes.append(Route("/mcp", endpoint=_mcp_asgi_app))


def _endpoint_name(path: str) -> str:
    """Derive the index key for a route template.

    Joins the literal (non-parameter) segments with ``_``, which reproduces
    the keys the old hand-written index used: ``/lookup/{domain}`` -> ``lookup``,
    ``/rdap/domain/{domain}`` -> ``rdap_domain``, ``/ssl/bulk`` -> ``ssl_bulk``.
    A collection route (trailing slash, e.g. ``/tld/``) gets an ``_index``
    suffix so it does not collide with its item route ``/tld/{tld}``.
    """
    segments = [s for s in path.split("/") if s and not s.startswith("{")]
    name = "_".join(segments) or "root"
    if path.endswith("/") and path != "/":
        name = f"{name}_index"
    return name


def _endpoint_index(target: FastAPI) -> dict[str, str]:
    """Map a stable name to every route template registered on ``target``.

    Generated from the route table rather than hand-maintained: the literal
    this replaces listed 10 entries against 20 mounted routers, so most of the
    API (availability, info, subdomains, dnssec, delegation, diff, caa,
    posture, confusables, tld, and every bulk/stream route) was undiscoverable
    from the index whose whole job is to advertise it.

    Takes the app explicitly — the caller passes ``request.app`` — rather than
    closing over the module-global ``app``. The two are not always the same
    object: anything that rebuilds the module (``importlib.reload``, which the
    hardening tests do ~30 times) rebinds the global while already-constructed
    clients keep serving the original app, so a module-global lookup would
    describe an app the caller is not talking to. Introspecting the app that
    is actually handling the request is the only answer that is always right.

    Keys match the previous scheme so existing consumers keep working. A
    hardening test asserts every route appears exactly once, so a future route
    whose derived name collides fails loudly instead of silently displacing
    another entry.

    Two sources, because neither alone is complete:

    * ``openapi()["paths"]`` for the documented API routes. Walking
      ``target.routes`` is NOT sufficient — as of FastAPI 0.141 an included
      router stays a lazy ``_IncludedRouter`` wrapper that exposes no ``path``
      and never flattens into ``routes``, so every router-mounted endpoint is
      invisible there. Older FastAPI did flatten, which is why this only shows
      up against a current release. The OpenAPI schema is the public,
      version-stable inventory and is cached on the app after first build.
    * ``target.routes`` entries that expose a plain ``path``, for raw
      Starlette routes the schema omits — today that is the ``/mcp`` ASGI
      mount, plus ``/health`` and ``/metrics``.
    """
    paths: set[str] = set(target.openapi().get("paths", {}))
    paths.update(
        path for route in target.routes if (path := getattr(route, "path", None))
    )
    index: dict[str, str] = {}
    for path in paths:
        if path == "/":
            continue
        index[_endpoint_name(path)] = path
    return dict(sorted(index.items()))


@app.get("/")
@limiter.limit("60/minute")
async def root(request: Request):
    """Root endpoint with API information."""
    return {
        "name": "Seer API",
        "version": __version__,
        "description": "Domain name helper API",
        "endpoints": _endpoint_index(request.app),
        "docs": "/docs" if DOCS_ENABLED else None,
    }


@app.get("/health")
@limiter.exempt
async def health():
    """Health check endpoint."""
    return {"status": "healthy"}


@app.get("/metrics")
@limiter.limit("10/minute")
async def get_metrics(request: Request):
    """Request metrics endpoint for observability.

    Restricted to localhost when SEER_METRICS_ENABLED is not set. The
    localhost gate checks ``request.client.host`` directly (the socket
    peer) rather than routing through ``get_client_ip``, because the
    proxy-aware helper trusts X-Forwarded-For and is therefore
    spoofable by remote clients. Metrics must remain tied to the actual
    TCP peer. Rate-limited independently of the auth gate to prevent
    trivial stats-scraping amplification (H12, M9).
    """
    metrics_enabled = os.environ.get("SEER_METRICS_ENABLED", "").lower() in ("1", "true", "yes")
    if not metrics_enabled:
        peer = request.client.host if request.client else ""
        if peer not in ("127.0.0.1", "::1"):
            from fastapi import HTTPException
            raise HTTPException(status_code=403, detail="Metrics endpoint is disabled")
    return metrics.snapshot()


def run():
    """Run the API server.

    Defaults to binding on the loopback interface (127.0.0.1). Set
    SEER_HOST=0.0.0.0 to bind publicly — but note that doing so also
    requires SEER_API_KEY to be set, or the lifespan hook will refuse
    to start.
    """
    import uvicorn

    host = os.environ.get("SEER_HOST", "127.0.0.1")
    # env_int, not a bare int(): a non-numeric SEER_PORT should give the same
    # readable RuntimeError the other tunables do (issue #50), not an opaque
    # ValueError traceback out of the entry point.
    port = env_int("SEER_PORT", 8000, min_value=1)
    reload = os.environ.get("SEER_RELOAD", "false").lower() in ("true", "1", "yes")

    uvicorn.run(
        "seer_api.main:app",
        host=host,
        port=port,
        reload=reload,
        # Uvicorn's default (proxy_headers=True, FORWARDED_ALLOW_IPS=127.0.0.1)
        # rewrites scope["client"] from X-Forwarded-For before the app sees
        # the request, bypassing SEER_TRUST_PROXY / SEER_TRUSTED_PROXY_IPS.
        # Keep the socket peer so `limiting.get_client_ip` is the only place
        # XFF is trusted.
        proxy_headers=False,
    )


if __name__ == "__main__":
    run()
