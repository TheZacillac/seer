"""The request edge: the guards every request passes before a route.

Optional bearer-token auth, the loopback-only posture without a key (the
non-loopback refusal and the DNS-rebinding ``Host`` guard), the browser
Origin / ``Sec-Fetch-Site`` guards for REST and /mcp, and the raw /mcp
route's own rate limit. ``main.py`` registers :func:`auth_middleware`; the
order of the middleware stack is documented there.
"""

import hmac
import ipaddress
import os
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse
from limits import parse_many as _parse_rate_limits

from .limiting import get_client_ip
from .mcp.server import rate_limiter as mcp_rate_limiter


def _csv_env(name: str) -> list[str]:
    """Non-empty, stripped entries of comma-separated env var ``name``."""
    return [v.strip() for v in os.environ.get(name, "").split(",") if v.strip()]


def _api_key() -> str:
    """The configured ``SEER_API_KEY``, read per call; '' means auth is off.

    Stripped, so a blank value (e.g. ``SEER_API_KEY=""`` from a
    secrets-manager placeholder) counts as unset rather than as a key.
    """
    return (os.environ.get("SEER_API_KEY") or "").strip()

# --- POST /mcp hardening (issue #55) ---------------------------------------
# /mcp is a raw Starlette Route, so the per-route `@limiter.limit` decorators do
# not cover it, and slowapi has no SlowAPIMiddleware registered (decorator mode).
# Rate-limit the highest-fan-out surface (it can drive seer_bulk_* = up to 100
# domains x concurrency) explicitly here with SEER_RATE_LIMIT, stored in
# SEER_RATE_LIMIT_STORAGE. SEER_RATE_LIMIT applies to /mcp ONLY: the REST
# routes each carry an explicit `@limiter.limit(...)`, which overrides the
# limiter's default (see limiting.py).
#
# The limiter is the MCP server's shared one (built lazily on first use); the
# limits themselves are parsed on the first /mcp request.
_mcp_rate_values: list | None = None


def _mcp_rate_ok(client_ip: str) -> bool:
    """Record a hit for ``client_ip`` against the /mcp limits; False if over.

    ``SEER_RATE_LIMIT`` may hold several limits (``"30/minute;500/day"``, the
    same multi-limit syntax slowapi accepts); every one is enforced. Parsing
    with ``limits.parse`` kept only the first and silently dropped the rest.
    Evaluated in order, stopping at the first exhausted limit — slowapi's own
    semantics for a multi-limit string.
    """
    global _mcp_rate_values
    if _mcp_rate_values is None:
        # Blank counts as unset, as for the other variables: parsing "" would
        # raise on every /mcp request.
        _mcp_rate_values = _parse_rate_limits(
            (os.environ.get("SEER_RATE_LIMIT") or "").strip() or "30/minute"
        )
    window = mcp_rate_limiter()
    return all(window.hit(item, "mcp", client_ip) for item in _mcp_rate_values)


_LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _is_loopback_host(host: str) -> bool:
    """Whether ``host`` names an interface that is unreachable off-box.

    Covers the whole IPv4 loopback range (127.0.0.0/8, not just 127.0.0.1),
    IPv6 loopback (``::1``, and the IPv4-mapped ``::ffff:127.0.0.1``), and the
    ``localhost`` hostname. The previous check was a literal ``!=
    "127.0.0.1"``, which refused to start on ``SEER_HOST=::1`` — a bind that
    is exactly as private as the default — with a "public bind without auth"
    error that misdescribed the situation.

    **Fails closed**: anything that isn't provably loopback (a real address, a
    hostname, ``0.0.0.0``, ``::``, or junk) returns False and therefore still
    requires ``SEER_API_KEY``. A wildcard bind like ``0.0.0.0`` is emphatically
    not loopback even though it *includes* the loopback interface.
    """
    candidate = host.strip().strip("[]").lower()
    if not candidate:
        return False
    if candidate == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        # A hostname we can't resolve to a literal — treat as public.
        return False
    # Unwrap IPv4-mapped IPv6 (``::ffff:127.0.0.1``) explicitly:
    # `IPv6Address.is_loopback` only learned to consult the mapped IPv4
    # address in later CPython releases (it is False on 3.12.0-3.12.3), so
    # relying on it made startup depend on the patch version.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _header_host(value: str) -> str:
    """Lowercased hostname of an Origin/Host header value, or '' if it has none.

    A value ``urlsplit`` cannot parse (``[``, ``[foo]:8000``, ``http://[``)
    has no hostname either: left to raise, the ``ValueError`` escaped the
    middleware as a 500 where the guards answer 421 / 403.
    """
    if not value:
        return ""
    try:
        hostname = urlsplit(value if "://" in value else "//" + value).hostname
    except ValueError:
        return ""
    return (hostname or "").lower()


def _origin_allowed(origin: str, allowed: list[str]) -> bool:
    """Whether ``origin`` matches an ``allowed`` entry.

    Same matching rules as the MCP SDK's DNS-rebinding check, so an
    ``SEER_MCP_ALLOWED_ORIGINS`` value means the same thing whichever layer
    enforces it: an exact match, or a ``scheme://host:*`` entry matching any
    port on that origin.
    """
    if origin in allowed:
        return True
    return any(
        entry.endswith(":*") and origin.startswith(entry[:-2] + ":")
        for entry in allowed
    )


def _origin_blocked(origin: str, allowed: list[str]) -> bool:
    """Whether the browser drive-by guard refuses a request from ``origin``.

    The one Origin policy for REST and /mcp; ``allowed`` is the surface's
    configured allowlist (``SEER_CORS_ORIGINS`` for REST,
    ``SEER_MCP_ALLOWED_ORIGINS`` for /mcp). Non-browser clients (curl, SDKs,
    stdio bridges) send no Origin and always pass. Otherwise, in order:

    * an allowlist is configured → only origins on it, whether or not
      ``SEER_API_KEY`` is set (an explicit origin policy stays in force);
    * ``SEER_API_KEY`` set → auth already blocks a drive-by (no bearer token);
    * otherwise (unauthenticated dev posture) → only loopback origins, so a
      page on another site cannot drive the API from the operator's browser.
    """
    if not origin:
        return False
    if allowed:
        return not _origin_allowed(origin, allowed)
    if _api_key():
        return False
    return not _is_loopback_host(_header_host(origin))


def _fetch_site_blocked(origin: str, fetch_site: str) -> bool:
    """Whether a browser request that carries no Origin is a drive-by.

    Browsers omit ``Origin`` on no-cors GETs (``<img>``, ``<script>``, a
    top-level navigation), so :func:`_origin_blocked` alone lets a page on
    another site drive the keyless API with one. They do send
    ``Sec-Fetch-Site`` on those requests, and a page cannot forge it:
    ``cross-site`` with no key is refused. Non-browser clients send neither
    header and pass; with ``SEER_API_KEY`` set, auth already refuses these.
    """
    if origin or _api_key():
        return False
    return fetch_site.strip().lower() == "cross-site"
def _mcp_origin_blocked(origin: str) -> bool:
    """:func:`_origin_blocked` for /mcp.

    With ``SEER_MCP_ALLOWED_HOSTS`` set, the SDK's DNS-rebinding protection is
    on and validates Host and Origin itself, so nothing is checked here.
    ``SEER_MCP_ALLOWED_ORIGINS`` on its own is enforced here: the SDK
    protection can't be enabled without a host list (it would 421 every
    request).
    """
    if _csv_env("SEER_MCP_ALLOWED_HOSTS"):
        return False
    return _origin_blocked(origin, _csv_env("SEER_MCP_ALLOWED_ORIGINS"))


def _host_allowed(host: str, allowed: list[str]) -> bool:
    """Whether a ``Host`` header value matches an ``allowed`` entry.

    The MCP SDK's DNS-rebinding matching, so ``SEER_ALLOWED_HOSTS`` and
    ``SEER_MCP_ALLOWED_HOSTS`` mean the same thing: an exact match, or a
    ``host:*`` entry matching any port on that host.
    """
    if host in allowed:
        return True
    return any(
        entry.endswith(":*") and host.startswith(entry[:-2] + ":") for entry in allowed
    )


def _host_blocked(route_path: str, host: str) -> bool:
    """Whether the DNS-rebinding guard refuses a request with ``Host: host``.

    Applied only without ``SEER_API_KEY`` (with one, a rebinding page has no
    bearer token). A rebinding page's requests are same-origin — a GET
    carries no ``Origin`` at all — so the Origin guard cannot see them; what
    gives them away is the ``Host``, which names the attacker's domain. So
    without a key only a loopback ``Host`` (``localhost``, ``127.0.0.0/8``,
    ``[::1]``, any port) or one listed in ``SEER_ALLOWED_HOSTS`` is served.

    /mcp with ``SEER_MCP_ALLOWED_HOSTS`` set is left to the MCP SDK, whose
    DNS-rebinding protection then validates ``Host`` against that list.
    """
    if route_path == "/mcp" and _csv_env("SEER_MCP_ALLOWED_HOSTS"):
        return False
    if _is_loopback_host(_header_host(host)):
        return False
    return not _host_allowed(host, _csv_env("SEER_ALLOWED_HOSTS"))


def _served_on_loopback(scope: dict) -> bool:
    """Whether the request arrived on a loopback interface.

    ``scope["server"]`` is the local socket address the connection was
    accepted on, so this catches a public listener however it was configured
    (``uvicorn seer_api.main:app --host 0.0.0.0`` never sets ``SEER_HOST``,
    which is all the startup check can see). A Unix socket reports no
    address (``None``) and an in-process transport such as Starlette's
    TestClient reports a hostname rather than an address: neither is a
    network interface, so both count as local.
    """
    server = scope.get("server")
    if not server:
        return True
    host = str(server[0])
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return True
    return _is_loopback_host(host)


def _route_path(request: Request) -> str:
    """The request path as the router matches it: ``root_path`` stripped.

    Under ``--root-path /api`` (ASGI ``root_path``) ``scope["path"]`` — and so
    ``request.url.path`` — carries the ``/api`` prefix, while Starlette routes
    on the path with the prefix removed. Comparing ``request.url.path``
    against route paths therefore missed: the /mcp guards were skipped for
    ``/api/mcp`` and ``/api/health`` lost its auth exemption. Mirrors
    Starlette's own (private) ``get_route_path``.
    """
    path: str = request.scope.get("path", "")
    root_path: str = request.scope.get("root_path", "")
    if root_path and path.startswith(root_path):
        rest = path[len(root_path):]
        if rest == "" or rest.startswith("/"):
            return rest
    return path
def auth_middleware(exempt_paths: frozenset[str]):
    """The ``http`` middleware enforcing the guards below, with
    ``exempt_paths`` (``/health``, and the docs when enabled) open without a
    key. A factory so ``main.py`` hands in its import-time docs setting."""

    async def middleware(request: Request, call_next):
        """Enforce optional bearer-token auth when SEER_API_KEY is set, plus the
        guards that keep the unauthenticated posture local.

        Reads `SEER_API_KEY` per request rather than from a module-level
        constant, so tests and rotating-secret deployments don't need an import
        reload to pick up the current key.
        """
        # Match paths the way the router does (root_path stripped); comparing
        # `request.url.path` skipped every check below under `--root-path`.
        route_path = _route_path(request)
        api_key = _api_key()

        # Without a key the API is only for this host. The lifespan refuses a
        # non-loopback SEER_HOST, but a server started another way (`uvicorn
        # seer_api.main:app --host 0.0.0.0`) never sets it — so every request
        # that arrived on a non-loopback interface is refused too.
        if not api_key and not _served_on_loopback(request.scope):
            return JSONResponse(
                {
                    "detail": "seer-api is listening on a non-loopback interface "
                    "without SEER_API_KEY; the operator must set SEER_API_KEY or "
                    "bind to 127.0.0.1"
                },
                status_code=503,
            )

        # DNS-rebinding guard: without a key, only a loopback (or explicitly
        # allowed) Host is served — see `_host_blocked`. 421 Misdirected Request,
        # the MCP SDK's answer to a Host it does not serve.
        if not api_key and _host_blocked(route_path, request.headers.get("host", "")):
            return JSONResponse(
                {
                    "detail": "Host not allowed without SEER_API_KEY; use a loopback "
                    "Host, or set SEER_ALLOWED_HOSTS or SEER_API_KEY"
                },
                status_code=421,
            )

        # Browser drive-by guard: a malicious page's fetch() carries a disallowed
        # Origin; non-browser clients send none. One policy for REST and /mcp —
        # see `_origin_blocked`. Applied before auth, regardless of credentials.
        origin = request.headers.get("origin", "")
        if route_path == "/mcp":
            if _mcp_origin_blocked(origin):
                return JSONResponse(
                    {
                        "detail": "cross-origin /mcp blocked; set "
                        "SEER_MCP_ALLOWED_ORIGINS or SEER_API_KEY to allow"
                    },
                    status_code=403,
                )
            # POST /mcp hardening (issue #55): rate-limit the raw /mcp route that
            # the @limiter.limit decorators miss, before auth, so an
            # unauthenticated flood is throttled too.
            if not _mcp_rate_ok(get_client_ip(request)):
                return JSONResponse(
                    {"detail": "rate limit exceeded"}, status_code=429
                )
        elif _origin_blocked(origin, _csv_env("SEER_CORS_ORIGINS")) or _fetch_site_blocked(
            origin, request.headers.get("sec-fetch-site", "")
        ):
            return JSONResponse(
                {
                    "detail": "cross-origin request blocked; set "
                    "SEER_CORS_ORIGINS or SEER_API_KEY to allow"
                },
                status_code=403,
            )

        if api_key:
            # Public endpoints are exempt. OPTIONS preflight is handled by the
            # outer CORSMiddleware and never reaches here, but we still short
            # the rare OPTIONS that falls through (non-preflight) so it isn't
            # spuriously rejected.
            if request.method == "OPTIONS" or route_path in exempt_paths:
                return await call_next(request)
            # Compare BYTES: `hmac.compare_digest` raises TypeError for str
            # operands containing non-ASCII characters, so an unauthenticated
            # `Authorization: Bearer été` was a 500 (and a non-ASCII key broke
            # every request). Starlette decodes header values as latin-1, so
            # re-encoding latin-1 recovers the exact wire bytes; the key is
            # encoded UTF-8 — what an HTTP client sends for a non-ASCII token —
            # with surrogateescape so an undecodable env value round-trips.
            # The auth scheme is case-insensitive (RFC 9110 §11.1): `bearer` and
            # `BEARER` are the same scheme; the token itself is compared exactly,
            # in constant time.
            provided = request.headers.get("Authorization", "").encode("latin-1")
            scheme, _, token = provided.partition(b" ")
            expected = api_key.encode("utf-8", "surrogateescape")
            if scheme.lower() != b"bearer" or not hmac.compare_digest(
                token.lstrip(b" "), expected
            ):
                return JSONResponse({"detail": "unauthorized"}, status_code=401)
        return await call_next(request)

    return middleware
