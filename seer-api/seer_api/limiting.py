"""Shared rate limiting configuration."""

from __future__ import annotations

import functools
import ipaddress
import logging
import os

from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from ._env import rate_limit_storage_uri

log = logging.getLogger("seer_api")


_Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _canonical(text: str) -> _Address | None:
    """``text`` as an address in canonical form, or None if it is not one.

    An IPv4-mapped IPv6 address (``::ffff:10.0.0.1``, how a dual-stack
    listener reports an IPv4 peer) is the IPv4 address it stands for;
    compared as text it never matched an IPv4 ``SEER_TRUSTED_PROXY_IPS``
    entry. A zone (``fe80::1%eth0``) is dropped. The same rule seer-server
    applies (``client_ip.rs``).
    """
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        return ip.ipv4_mapped or ipaddress.IPv6Address(int(ip))
    return ip


def _bucket(ip: _Address) -> str:
    """The key a caller at ``ip`` is rate-limited under.

    An IPv6 caller is counted by /64: one subscriber usually holds a whole
    /64, so a key per address let one caller take a fresh budget with every
    request. Mirrors seer-server's ``limit::bucket``.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        return str(ipaddress.IPv6Address((int(ip) >> 64) << 64))
    return str(ip)


def _trusted_proxies() -> frozenset[str]:
    """Parse ``SEER_TRUSTED_PROXY_IPS`` into a set of trusted peer IPs.

    Only literal IPv4/IPv6 addresses are accepted — CIDR-style entries
    (`10.0.0.0/8`) silently never match `request.client.host` (always a
    bare IP) and would fail open. Reject them at parse time with a log
    warning rather than silently disabling proxy trust. Entries are kept in
    canonical form (see `_canonical`), the form peers are compared in.

    The env var is read on every request (not cached at import time) so that
    tests can set it via monkeypatch without reloading the module, but the
    parse is memoized per raw value: re-parsing per request logged the CIDR
    warning once per request, flooding a misconfigured deployment's log. A
    changed value is parsed (and warned about) once.
    """
    return _parse_trusted_proxies(os.environ.get("SEER_TRUSTED_PROXY_IPS", ""))


@functools.lru_cache(maxsize=8)
def _parse_trusted_proxies(raw_value: str) -> frozenset[str]:
    out: set[str] = set()
    for raw in raw_value.split(","):
        entry = raw.strip()
        if not entry:
            continue
        ip = _canonical(entry)
        if ip is None:
            log.warning(
                "SEER_TRUSTED_PROXY_IPS entry %r is not a bare IP address; "
                "ignoring (CIDR ranges are not supported)",
                entry,
            )
            continue
        out.add(str(ip))
    return frozenset(out)


def _proxy_trust_enabled() -> bool:
    return os.environ.get("SEER_TRUST_PROXY", "").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def get_client_ip(request: Request) -> str:
    """The rate-limit identity of the client, trusting ``X-Forwarded-For``
    only when the socket peer is in the ``SEER_TRUSTED_PROXY_IPS`` allowlist.

    Previously we trusted ``X-Forwarded-For`` whenever
    ``SEER_TRUST_PROXY=true``, which meant any client hitting the API
    directly could spoof their IP with a forged header and bypass the
    per-IP rate limit. Now the header is only honored when the socket
    peer itself is a known reverse proxy. Without that pin, any remote
    request gets attributed to its real ``request.client.host``.

    Addresses are compared in canonical form and returned as the bucket
    they are counted under (`_canonical`, `_bucket`): an IPv4-mapped address
    is its IPv4 address, an IPv6 address its /64.
    """
    peer = request.client.host if request.client else ""
    peer_ip = _canonical(peer)
    if peer_ip is None:
        # No socket address (a Unix socket, an in-process transport): there
        # is nothing to match against the allowlist, so XFF is ignored.
        return peer if peer else get_remote_address(request)
    if _proxy_trust_enabled():
        trusted = _trusted_proxies()
        if str(peer_ip) in trusted:
            # Join EVERY X-Forwarded-For header line, in order. A proxy may
            # add its hop as a separate header line instead of extending the
            # existing one (HAProxy `option forwardfor` does), and
            # `headers.get()` returns only the FIRST line — the one the
            # client sent — which would let the spoofable value win the
            # right-to-left walk below. Multiple lines are equivalent to one
            # comma-joined line (RFC 9110 §5.3).
            forwarded = ",".join(request.headers.getlist("x-forwarded-for"))
            # Standard reverse proxies (e.g. nginx
            # `$proxy_add_x_forwarded_for`) APPEND the real client IP to
            # any existing X-Forwarded-For, so the LEFTMOST entry is
            # client-supplied and spoofable. Walk the list from the
            # RIGHT, skipping blank entries and trusted proxies; the first
            # other entry is the real client as seen by the innermost proxy
            # we trust. If that entry is not an IP address (`ip:port`,
            # junk), or every entry is a trusted proxy, fall back to the
            # socket peer — never to a value further left, which the client
            # chose, and never to the text itself as an identity.
            for raw in reversed(forwarded.split(",")):
                entry = raw.strip()
                if not entry:
                    continue
                ip = _canonical(entry)
                if ip is None:
                    break
                if str(ip) in trusted:
                    continue
                return _bucket(ip)
        # Either no allowlist set or the peer is not in it: ignore XFF.
    return _bucket(peer_ip)


# NOTE: In-memory rate limiting is per-worker. With multiple uvicorn workers,
# the effective rate limit is multiplied by the worker count. The application
# lifespan refuses to start with WEB_CONCURRENCY>1 and the default memory://
# store (a `--workers`/`-w` flag is invisible to it: see main.lifespan); for
# multi-worker deployments set SEER_RATE_LIMIT_STORAGE to a Redis URL:
#   export SEER_RATE_LIMIT_STORAGE="redis://localhost:6379"
_storage_uri = rate_limit_storage_uri()
# SEER_RATE_LIMIT governs the raw POST /mcp route (enforced by main.py's
# `_mcp_rate_ok`); it does NOT change any REST limit. Every REST route declares
# its own `@limiter.limit(...)`, which overrides slowapi's `default_limits`,
# and no SlowAPIMiddleware is installed to apply defaults to undecorated
# routes. It is still passed here so that a future undecorated route served
# through a SlowAPIMiddleware would inherit it rather than go unlimited.
_default_rate_limit = os.environ.get("SEER_RATE_LIMIT", "30/minute")
limiter = Limiter(
    key_func=get_client_ip,
    default_limits=[_default_rate_limit],
    storage_uri=_storage_uri,
    # Bucket per (client, route), not slowapi's default per (client, concrete
    # URL). With key_style="url" every distinct path parameter got a fresh
    # budget — `/takeover/a1.com`, `/takeover/a2.com`, … (or case / trailing-
    # dot spellings of one domain) each passed a "5/minute" limit — so the
    # limit bounded nothing on any path-parameter route.
    key_style="endpoint",
)
