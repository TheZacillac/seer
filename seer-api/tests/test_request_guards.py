"""Request-level guards, error typing, deadlines and rate-limit scoping.

Hermetic: every seer binding a request reaches is monkeypatched.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time

import pytest
from fastapi.testclient import TestClient

import seer
from seer_api import _run, streaming
from seer_api.errors import ServerBusy
from seer_api.main import app
from seer_api.mcp import server as mcp_server

# ---------------------------------------------------------------------------
# SSRF pre-check: only a reserved-address refusal blocks the request
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        seer.DnsError("DNS resolution failed"),
        TimeoutError("Operation timed out"),
    ],
)
def test_inconclusive_ssrf_precheck_falls_through_to_core(monkeypatch, client, exc):
    """Regression: an unresolvable target made the pre-check raise a non-
    ValueError that escaped as a bare 500. Core re-vets (and pins) the target
    itself and reports its own error, so the request must reach it."""

    def _inconclusive(host, port):
        raise exc

    calls: list = []
    monkeypatch.setattr(seer, "validate_public_host", _inconclusive, raising=False)
    monkeypatch.setattr(seer, "status", lambda d: calls.append(d) or {"domain": d}, raising=False)
    resp = client.get("/status/does-not-resolve.example")
    assert resp.status_code == 200, resp.text
    assert calls == ["does-not-resolve.example"]

    monkeypatch.setattr(seer, "ssl", lambda d: calls.append(d) or {"domain": d}, raising=False)
    out = asyncio.run(mcp_server.call_tool("seer_ssl", {"domain": "does-not-resolve.example"}))
    assert not getattr(out, "is_error", False), out


def test_mcp_bulk_leaves_reserved_hosts_to_core(monkeypatch):
    """MCP bulk status/SSL no longer pre-check (sequentially, up to 100
    hosts): core refuses a reserved host per row."""

    def _no_precheck(*_a, **_kw):
        raise AssertionError("bulk tools must not pre-check hosts")

    seen: list = []
    monkeypatch.setattr(seer, "validate_public_host", _no_precheck, raising=False)
    monkeypatch.setattr(
        seer, "bulk_status", lambda domains, c: seen.append(domains) or [], raising=False
    )
    out = asyncio.run(mcp_server.call_tool("seer_bulk_status", {"domains": ["10.0.0.1"]}))
    assert not getattr(out, "is_error", False), out
    assert seen == [["10.0.0.1"]]


def test_precheck_and_work_share_one_deadline(monkeypatch, client):
    """Regression: the pre-check and the core call each got a full
    SEER_REQUEST_TIMEOUT (MCP: up to three), so a request could take a
    multiple of the configured deadline. Now they run in one dispatch."""
    monkeypatch.setattr(_run, "_REQUEST_TIMEOUT", 0.5)

    def _slow_validate(host, port):
        time.sleep(0.3)

    def _slow_status(domain):
        time.sleep(0.3)
        return {"domain": domain}

    monkeypatch.setattr(seer, "validate_public_host", _slow_validate, raising=False)
    monkeypatch.setattr(seer, "status", _slow_status, raising=False)
    resp = client.get("/status/93.184.215.14")  # an IP literal is pre-checked
    assert resp.status_code == 504, resp.text


# ---------------------------------------------------------------------------
# SEER_REQUEST_TIMEOUT bounds SSE streams
# ---------------------------------------------------------------------------


@pytest.fixture
def one_stream_slot(monkeypatch):
    monkeypatch.setattr(_run, "_BULK", _run.JobCap("bulk", 1))


def test_stream_wait_for_a_slot_is_bounded(monkeypatch, one_stream_slot):
    """Regression: a stream queued behind busy slots waited forever. Running
    out of the deadline while queued is a ServerBusy (503): nothing started."""
    monkeypatch.setattr(_run, "_REQUEST_TIMEOUT", 0.2)
    release = threading.Event()

    def blocking_bulk(domains, progress=None):
        release.wait(5.0)
        return []

    async def scenario() -> None:
        await streaming.stream_bulk(blocking_bulk, ["a.com"])  # takes the slot
        with pytest.raises(ServerBusy):
            await streaming.stream_bulk(blocking_bulk, ["b.com"])
        release.set()

    asyncio.run(scenario())


def test_stream_outliving_the_deadline_ends_with_an_error_event(monkeypatch, one_stream_slot):
    """Regression: SSE streams ignored SEER_REQUEST_TIMEOUT entirely."""
    monkeypatch.setattr(_run, "_REQUEST_TIMEOUT", 0.2)
    release = threading.Event()

    def slow_bulk(domains, progress=None):
        release.wait(5.0)
        return [{"success": True}]

    async def scenario() -> list[bytes]:
        resp = await streaming.stream_bulk(slow_bulk, ["a.com"])
        chunks = [chunk async for chunk in resp.body_iterator]
        release.set()
        return chunks

    start = time.monotonic()
    chunks = asyncio.run(scenario())
    assert time.monotonic() - start < 2
    assert chunks[-1].startswith(b"event: error\n")
    assert b"request timed out" in chunks[-1]


# ---------------------------------------------------------------------------
# Unauthenticated posture: loopback listener only, no cross-origin drive-by
# ---------------------------------------------------------------------------


def _no_key(monkeypatch):
    monkeypatch.delenv("SEER_API_KEY", raising=False)
    monkeypatch.delenv("SEER_CORS_ORIGINS", raising=False)
    monkeypatch.delenv("SEER_MCP_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("SEER_MCP_ALLOWED_ORIGINS", raising=False)


def test_request_on_public_interface_without_key_is_refused(monkeypatch):
    """Regression: `uvicorn seer_api.main:app --host 0.0.0.0` never sets
    SEER_HOST, so the startup check passed and the API served the network
    unauthenticated. scope["server"] is the interface the request came in on."""
    _no_key(monkeypatch)
    resp = TestClient(app, base_url="http://192.0.2.10:8000").get("/health")
    assert resp.status_code == 503
    assert "SEER_API_KEY" in resp.json()["detail"]
    # Loopback listeners (v4 and v6) keep working without a key.
    assert TestClient(app, base_url="http://127.0.0.1:8000").get("/health").status_code == 200
    assert TestClient(app, base_url="http://[::1]:8000").get("/health").status_code == 200


def test_request_on_public_interface_with_key_is_served(monkeypatch):
    monkeypatch.setenv("SEER_API_KEY", "k")
    c = TestClient(app, base_url="http://192.0.2.10:8000")
    assert c.get("/health").status_code == 200
    assert c.get("/lookup/example.com").status_code == 401


_REBOUND_HOST = "rebind.attacker.example:8000"


@pytest.mark.parametrize("path", ["/tld/com", "/metrics", "/"])
def test_dns_rebinding_without_key_is_refused(monkeypatch, path):
    """Regression: with no key the drive-by guard keyed only on Origin, so a
    DNS-rebinding page (same-origin GET: the attacker's Host, no Origin)
    was served — /metrics included, as the TCP peer is 127.0.0.1."""
    _no_key(monkeypatch)
    monkeypatch.delenv("SEER_ALLOWED_HOSTS", raising=False)
    monkeypatch.setattr(seer, "tld_info", lambda t: {"tld": t}, raising=False)
    c = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 5555))
    resp = c.get(path, headers={"Host": _REBOUND_HOST})
    assert resp.status_code == 421, resp.text
    assert "Host" in resp.json()["detail"]


@pytest.mark.parametrize("host", ["[", "[foo]:8000"])
def test_malformed_host_is_refused_not_a_server_error(monkeypatch, host):
    """Regression: `urlsplit` raises on an unbalanced or non-address bracketed
    host, and the ValueError escaped the middleware as a 500 with a traceback."""
    _no_key(monkeypatch)
    monkeypatch.delenv("SEER_ALLOWED_HOSTS", raising=False)
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    resp = c.get("/health", headers={"Host": host})
    assert resp.status_code == 421, (host, resp.text)
    assert "Host" in resp.json()["detail"]


@pytest.mark.parametrize("origin", ["http://[", "http://[foo]"])
def test_malformed_origin_is_refused_not_a_server_error(monkeypatch, origin):
    """Regression: the same ValueError, reached through the Origin guard."""
    _no_key(monkeypatch)
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    resp = c.get("/health", headers={"Origin": origin})
    assert resp.status_code == 403, (origin, resp.text)
    assert "cross-origin" in resp.json()["detail"]


@pytest.mark.parametrize("host", ["localhost:8000", "127.0.0.1:8000", "[::1]:8000", "localhost"])
def test_loopback_host_is_served_without_key(monkeypatch, host):
    _no_key(monkeypatch)
    monkeypatch.delenv("SEER_ALLOWED_HOSTS", raising=False)
    monkeypatch.setattr(seer, "tld_info", lambda t: {"tld": t}, raising=False)
    resp = TestClient(app, base_url="http://localhost").get("/tld/com", headers={"Host": host})
    assert resp.status_code == 200, (host, resp.text)


def test_allowed_hosts_admits_its_names_without_key(monkeypatch):
    _no_key(monkeypatch)
    monkeypatch.setenv("SEER_ALLOWED_HOSTS", "seer.internal:*, api.lan:8000")
    monkeypatch.setattr(seer, "tld_info", lambda t: {"tld": t}, raising=False)
    c = TestClient(app, base_url="http://localhost")
    assert c.get("/tld/com", headers={"Host": "seer.internal:9000"}).status_code == 200
    assert c.get("/tld/com", headers={"Host": "api.lan:8000"}).status_code == 200
    assert c.get("/tld/com", headers={"Host": "api.lan:8001"}).status_code == 421
    assert c.get("/tld/com", headers={"Host": _REBOUND_HOST}).status_code == 421


def test_foreign_host_is_served_with_key(monkeypatch):
    """With a key, bearer auth already stops a rebinding page (it has no
    token), and a public deployment is reached by its own name."""
    monkeypatch.setenv("SEER_API_KEY", "k")
    monkeypatch.setattr(seer, "tld_info", lambda t: {"tld": t}, raising=False)
    c = TestClient(app, base_url="http://192.0.2.10:8000")
    headers = {"Host": "seer.example.com", "Authorization": "Bearer k"}
    assert c.get("/tld/com", headers=headers).status_code == 200


def test_mcp_host_check_is_left_to_the_sdk_when_mcp_hosts_are_set(monkeypatch):
    """With SEER_MCP_ALLOWED_HOSTS set the MCP SDK validates Host for /mcp
    itself; the REST guard must not refuse a host that list admits."""
    from seer_api import guards

    _no_key(monkeypatch)
    monkeypatch.delenv("SEER_ALLOWED_HOSTS", raising=False)
    assert guards._host_blocked("/tld/com", "mcp.lan:8000")
    assert guards._host_blocked("/mcp", "mcp.lan:8000")
    monkeypatch.setenv("SEER_MCP_ALLOWED_HOSTS", "mcp.lan:*")
    assert not guards._host_blocked("/mcp", "mcp.lan:8000")
    assert guards._host_blocked("/tld/com", "mcp.lan:8000")


def test_cross_origin_rest_request_blocked_without_key(monkeypatch, client):
    """Regression: with no key, REST sent `Access-Control-Allow-Origin: *`
    and checked no Origin, so any web page could drive the API from the
    operator's browser. /mcp already had this guard; REST now shares it."""
    _no_key(monkeypatch)
    monkeypatch.setattr(seer, "lookup", lambda d: {"domain": d}, raising=False)
    resp = client.get("/lookup/example.com", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers}
    for origin in ("http://localhost:3000", "http://127.0.0.1:8000"):
        resp = client.get("/lookup/example.com", headers={"Origin": origin})
        assert resp.status_code == 200, (origin, resp.text)
    # No Origin (curl, SDKs): allowed, and no CORS headers are sent by default.
    resp = client.get("/lookup/example.com")
    assert resp.status_code == 200
    assert "access-control-allow-origin" not in {k.lower() for k in resp.headers}


def test_cross_site_request_without_origin_blocked_without_key(monkeypatch, client):
    """Regression: a no-cors GET (`<img src=…>`, a navigation) carries no
    Origin, so the guard read it as a non-browser client and ran it."""
    _no_key(monkeypatch)
    calls = []
    monkeypatch.setattr(seer, "lookup", lambda d: calls.append(d) or {"domain": d}, raising=False)
    resp = client.get("/lookup/example.com", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403
    assert calls == []
    # The page's own requests and a typed URL are not cross-site.
    for site in ("same-origin", "none"):
        resp = client.get("/lookup/example.com", headers={"Sec-Fetch-Site": site})
        assert resp.status_code == 200, site
    # With a key, auth is the guard: the request gets as far as the 401.
    monkeypatch.setenv("SEER_API_KEY", "k")
    resp = client.get("/lookup/example.com", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "body",
    [
        b'{"domains":["a.com"],"concurrency":NaN}',
        b'{"domains":["a.com"],"concurrency":Infinity}',
        b'{"domains":[NaN]}',
        b'{"domains":["a\\ud800.com"],"concurrency":"x"}',
    ],
)
def test_unencodable_invalid_body_is_422_not_500(monkeypatch, body):
    """Regression: the default 422 echoed the input, which cannot be encoded
    when it holds NaN/Infinity or a lone surrogate, so the reply was a 500."""
    _no_key(monkeypatch)
    monkeypatch.setattr(seer, "bulk_lookup", lambda *a, **k: [], raising=False)
    quiet = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    resp = quiet.post("/lookup/bulk", content=body, headers={"content-type": "application/json"})
    assert resp.status_code == 422, resp.text
    assert all(set(e) == {"loc", "msg", "type"} for e in resp.json()["detail"])


def test_own_rate_limit_uses_the_detail_shape_with_retry_after(monkeypatch, client):
    """Regression: the API's own 429 answered `{"error": …}` with no
    Retry-After, unlike every other error (and an upstream 429)."""
    _no_key(monkeypatch)
    monkeypatch.setattr(seer, "takeover", lambda *a, **k: {"domain": "x.com"}, raising=False)
    responses = [client.get("/takeover/ratelimit-shape.com") for _ in range(8)]
    limited = [r for r in responses if r.status_code == 429]
    assert limited, [r.status_code for r in responses]
    assert limited[0].json()["detail"].startswith("Rate limit exceeded")
    assert int(limited[0].headers["retry-after"]) >= 1


def test_an_upstream_rate_limit_carries_retry_after(monkeypatch, client):
    """Regression: the 429 passed on for a registry's own limit had no
    Retry-After. 60, as seer-server sends."""
    _no_key(monkeypatch)

    def _limited(_domain):
        raise seer.RateLimitedError("registry rate limit")

    monkeypatch.setattr(seer, "whois", _limited, raising=False)
    resp = client.get("/whois/example.com")
    assert resp.status_code == 429
    assert resp.headers["retry-after"] == "60"


def test_control_characters_never_reach_the_logs(monkeypatch, client, caplog):
    """Regression: `%0A` in a domain forged a second log record, and ESC in
    the path reached the request log raw."""
    _no_key(monkeypatch)

    def _reject(domain):
        raise ValueError(f"Invalid domain name: {domain}")

    monkeypatch.setattr(seer, "whois", _reject, raising=False)
    with caplog.at_level(logging.INFO, logger="seer_api"):
        resp = client.get("/whois/a.b%0AWARNING:seer_api:FORGED%1b[2J")
    assert resp.status_code == 400
    messages = [r.getMessage() for r in caplog.records]
    assert any("FORGED" in m for m in messages), messages
    assert not any("\n" in m or "\x1b" in m for m in messages), messages


@pytest.mark.parametrize(
    "uri", ["memory://", "MEMORY://", "memory:// ", "memory://x", "async+memory://"]
)
def test_every_spelling_of_the_memory_store_is_recognized(uri):
    """Regression: the multi-worker check compared the URI to the exact
    string `memory://`, so another spelling of the same store passed."""
    from seer_api import main

    assert main._is_memory_storage(uri)
    assert not main._is_memory_storage("redis://host:6379")


def test_a_scoped_address_is_not_resolved_by_the_precheck(monkeypatch):
    """Regression: Python accepts `fe80::1%eth0` as a literal, core does not,
    so the pre-check had core resolve it — an oracle for interface names."""
    from seer_api import ssrf

    def _never(host, port):
        raise AssertionError(f"resolved {host}")

    monkeypatch.setattr(seer, "validate_public_host", _never, raising=False)
    ssrf.vet_host("fe80::1%nosuchif0")
    ssrf.vet_host("fe80::1%lo")


@pytest.mark.parametrize(
    "body",
    [
        {"domains": ["", "   "]},
        {"domains": ["example.com", " "]},
        {"domains": ["example.com"], "concurrency": True},
    ],
)
def test_rest_bulk_body_holds_the_contract_mcp_enforces(monkeypatch, client, body):
    """Regression: REST accepted blank domains and a boolean concurrency
    that the MCP bulk tools reject, though both claim one contract."""
    _no_key(monkeypatch)
    calls = []
    monkeypatch.setattr(seer, "bulk_lookup", lambda *a, **k: calls.append(a) or [], raising=False)
    resp = client.post("/lookup/bulk", json=body)
    assert resp.status_code == 422, resp.text
    assert calls == []


@pytest.mark.parametrize(
    "spelling",
    ["127.0.0.1", "127.0.0.1.", "127.0.0.1:443", "x@127.0.0.1", " 127.0.0.1", "https://127.0.0.1/"],
)
def test_every_spelling_of_a_reserved_literal_gets_the_precheck(monkeypatch, spelling):
    """Regression: the literal test ran on the raw input while core
    normalizes first, so `127.0.0.1.` and `127.0.0.1:443` skipped the
    documented 400 and got whatever core answered instead."""
    from seer_api import ssrf

    def _normalize(host):
        # What seer-core's `normalize_host` returns for these inputs.
        return "127.0.0.1"

    seen = []

    def _refuse(host, port):
        seen.append(host)
        raise ValueError(f"Invalid input: refusing to connect to reserved address: {host}")

    monkeypatch.setattr(seer, "normalize_host", _normalize, raising=False)
    monkeypatch.setattr(seer, "validate_public_host", _refuse, raising=False)
    with pytest.raises(ValueError, match="reserved"):
        ssrf.vet_host(spelling)
    assert seen == ["127.0.0.1"]


def test_a_hostname_is_still_never_prechecked(monkeypatch):
    from seer_api import ssrf

    def _never(host, port):
        raise AssertionError(f"pre-checked {host}")

    monkeypatch.setattr(seer, "normalize_host", lambda h: h.lower(), raising=False)
    monkeypatch.setattr(seer, "validate_public_host", _never, raising=False)
    ssrf.vet_host("Internal.Corp.Example")


def test_cors_allowlist_admits_its_origins(monkeypatch):
    import importlib

    import seer_api.main as main

    _no_key(monkeypatch)
    monkeypatch.setenv("SEER_CORS_ORIGINS", "https://app.example")
    monkeypatch.setattr(seer, "lookup", lambda d: {"domain": d}, raising=False)
    importlib.reload(main)
    try:
        c = TestClient(main.app, base_url="http://localhost")
        resp = c.get("/lookup/example.com", headers={"Origin": "https://app.example"})
        assert resp.status_code == 200
        assert resp.headers["access-control-allow-origin"] == "https://app.example"
        resp = c.get("/lookup/example.com", headers={"Origin": "https://evil.example"})
        assert resp.status_code == 403
    finally:
        monkeypatch.delenv("SEER_CORS_ORIGINS")
        importlib.reload(main)


def test_cross_origin_rest_request_allowed_with_key(monkeypatch, client):
    monkeypatch.setenv("SEER_API_KEY", "k")
    monkeypatch.delenv("SEER_CORS_ORIGINS", raising=False)
    monkeypatch.setattr(seer, "lookup", lambda d: {"domain": d}, raising=False)
    resp = client.get(
        "/lookup/example.com",
        headers={"Origin": "https://evil.example", "Authorization": "Bearer k"},
    )
    assert resp.status_code == 200


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "bEaReR"])
def test_bearer_scheme_is_case_insensitive(monkeypatch, client, scheme):
    """RFC 9110 §11.1: auth schemes are case-insensitive; the token is not."""
    monkeypatch.setenv("SEER_API_KEY", "s3cret")
    monkeypatch.setattr(seer, "lookup", lambda d: {"domain": d}, raising=False)
    ok = client.get("/lookup/example.com", headers={"Authorization": f"{scheme} s3cret"})
    assert ok.status_code == 200
    bad = client.get("/lookup/example.com", headers={"Authorization": f"{scheme} S3CRET"})
    assert bad.status_code == 401
    other = client.get("/lookup/example.com", headers={"Authorization": "Basic s3cret"})
    assert other.status_code == 401


# ---------------------------------------------------------------------------
# Typed core errors -> HTTP status, by class
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc,status",
    [
        (seer.RateLimitedError("Rate limited - please try again later"), 429),
        (seer.WhoisServerNotFoundError("WHOIS server not found for this TLD"), 404),
        (seer.UpstreamError("RDAP lookup failed"), 502),
        (seer.DnsError("DNS resolution failed"), 502),
        (seer.LookupFailedError("Lookup failed for example.com"), 502),
        (seer.SeerError("Operation failed"), 500),
        (seer.ConfigError("Configuration error"), 500),
    ],
)
def test_typed_core_errors_map_to_status(monkeypatch, client, exc, status):
    """Regression: every non-builtin core error was a 500 — a rate-limited
    upstream or an unsupported TLD included."""

    def _raising(_domain):
        raise exc

    monkeypatch.setattr(seer, "whois", _raising, raising=False)
    resp = client.get("/whois/example.zz")
    assert resp.status_code == status, resp.text
    # Core's sanitized message is surfaced (it is safe by construction).
    assert resp.json()["detail"] == str(exc)


def test_client_errors_are_logged_without_traceback(monkeypatch, client, caplog):
    """Regression: every 4xx was logged with `logger.exception` and a full
    traceback."""

    def _raising(_domain):
        raise ValueError("Invalid domain name: x")

    monkeypatch.setattr(seer, "whois", _raising, raising=False)
    with caplog.at_level(logging.INFO, logger="seer_api"):
        assert client.get("/whois/x").status_code == 400
    records = [r for r in caplog.records if "rejected" in r.getMessage()]
    assert records and all(r.exc_info is None for r in records)
    assert all(r.levelno == logging.INFO for r in records)


# ---------------------------------------------------------------------------
# Rate limits
# ---------------------------------------------------------------------------


def test_bulk_and_stream_share_one_budget(monkeypatch, client):
    """Regression: /x/bulk and /x/bulk/stream each carried their own limit,
    doubling the budget for one operation."""
    monkeypatch.setattr(seer, "bulk_status", lambda domains, c, progress=None: [], raising=False)
    body = {"domains": ["example.com"]}
    for _ in range(5):  # HEAVY_LIMIT
        assert client.post("/status/bulk", json=body).status_code == 200
    assert client.post("/status/bulk/stream", json=body).status_code == 429


def test_root_index_is_rate_limited(client):
    for _ in range(60):
        assert client.get("/").status_code == 200
    assert client.get("/").status_code == 429


def test_mcp_tool_limit_is_per_client(monkeypatch):
    """Regression: per-tool limits were keyed per process, so one client
    exhausting seer_confusables locked every other client out of it."""
    monkeypatch.setattr(seer, "confusables", lambda d, c: {"domain": d}, raising=False)
    args = {"domain": "example.com"}
    for _ in range(5):
        out = asyncio.run(mcp_server.call_tool("seer_confusables", args, "198.51.100.1"))
        assert not getattr(out, "is_error", False)
    out = asyncio.run(mcp_server.call_tool("seer_confusables", args, "198.51.100.1"))
    assert out.is_error is True
    out = asyncio.run(mcp_server.call_tool("seer_confusables", args, "198.51.100.2"))
    assert not getattr(out, "is_error", False), "another client shared the budget"


def test_mcp_client_key_comes_from_the_http_request(monkeypatch):
    """Over Streamable HTTP the SDK attaches the Starlette request; the key is
    the same client IP the /mcp gate uses. Without one (stdio), a fixed key."""
    from types import SimpleNamespace

    from starlette.requests import Request

    request = Request({"type": "http", "headers": [], "client": ("203.0.113.9", 5000)})
    assert mcp_server._client_key(SimpleNamespace(request=request)) == "203.0.113.9"
    assert mcp_server._client_key(SimpleNamespace(request=None)) == "stdio"


def test_mcp_subdomains_has_a_per_tool_limit():
    assert mcp_server._TOOL_RATE_LIMITS["seer_subdomains"] == "5/minute"


# ---------------------------------------------------------------------------
# MCP input caps and the TLD catalog tool
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool,args",
    [
        ("seer_lookup", {"domain": "a" * 254}),
        ("seer_bulk_lookup", {"domains": ["a" * 254]}),
        ("seer_rdap_ip", {"ip": "1" * 46}),
        ("seer_dig", {"domain": "example.com", "nameserver": "x" * 513}),
    ],
)
def test_mcp_string_arguments_are_capped_like_rest(tool, args):
    """Regression: `_require_str` had no length cap (REST caps a domain at 253)."""
    with pytest.raises(ValueError, match="characters"):
        asyncio.run(mcp_server.execute_tool(tool, args))


def test_mcp_tld_list_tool(monkeypatch):
    monkeypatch.setattr(seer, "all_tlds", lambda: ["com", "net"], raising=False)
    assert asyncio.run(mcp_server.execute_tool("seer_tld_list", {})) == ["com", "net"]
