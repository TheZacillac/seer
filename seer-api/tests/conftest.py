"""Shared pytest fixtures.

The real `seer` module is a compiled PyO3 extension that may not be
installed in minimal CI environments. Stub it with a no-op module so the
FastAPI app can be imported for unit tests that target routing, auth, and
validation behavior (none of which actually need to hit the network).
"""

from __future__ import annotations

import sys
import types


def _install_seer_stub() -> None:
    if "seer" in sys.modules:
        return
    # Prefer the real compiled module when it's importable. The streaming
    # integration test needs real bulk_* calls; other tests don't invoke
    # seer at all (they exercise validation/auth paths that short-circuit
    # before the router calls into seer).
    try:
        import seer  # noqa: F401
        return
    except ImportError:
        pass
    stub = types.ModuleType("seer")
    # Lets a test skip only here, never for a compiled binding that is stale.
    stub._IS_STUB = True

    def _unused(*_args, **_kwargs):  # pragma: no cover - never hit in unit tests
        raise RuntimeError("seer stub should not be called in these tests")

    # Keep in sync with the #[pymodule] exports in seer-py/src/lib.rs.
    # `validate_public_host` is intentionally NOT stubbed: test_hardening's
    # autouse `_real_seer_validator` fixture keys off the attribute being
    # absent to install a Python fallback validator for SSRF tests. Nor is
    # `nameserver_target` (seer-core's spec parser): tests that need it skip
    # on this stub (`_IS_STUB`).
    for name in (
        "lookup",
        "whois",
        "rdap_domain",
        "rdap_ip",
        "rdap_asn",
        "rdap_auto",
        "dig",
        "propagation",
        "status",
        "info",
        "bulk_lookup",
        "bulk_whois",
        "bulk_dig",
        "bulk_status",
        "bulk_propagation",
        "bulk_info",
        "bulk_availability",
        "availability",
        "subdomains",
        "subdomains_classify",
        "ssl",
        "dnssec",
        "delegation",
        "caa",
        "blocklist",
        "routing",
        "abuse",
        "parked",
        "stack",
        "https_service",
        "posture",
        "headers",
        "audit",
        "takeover",
        "confusables",
        "dns_compare",
        "dns_follow",
        "dns_trace",
        "cancel_follow",
        "diff",
        "tld_info",
        "all_tlds",
    ):
        setattr(stub, name, _unused)

    # bulk_ssl needs a returning stub (parallel shape to a real bulk_*
    # result) so the validation/SSRF tests that exercise /ssl/bulk don't
    # blow up if a request makes it past the guard to the seer call.
    def _stub_bulk_ssl(domains, concurrency, progress=None):  # pragma: no cover
        results = []
        for idx, domain in enumerate(domains, start=1):
            if progress is not None:
                progress(idx, len(domains), domain)
            results.append(
                {
                    "success": True,
                    "data": {
                        "domain": domain,
                        "chain": [],
                        "san_names": [],
                        "is_valid": True,
                    },
                    "error": None,
                    "duration_ms": 0,
                    "operation": {"result_type": "ssl"},
                }
            )
        return results

    stub.bulk_ssl = _stub_bulk_ssl

    # `ssrf.vet_host` normalizes every non-literal host before its literal
    # check; identity keeps a hostname a hostname, as core would.
    stub.normalize_host = lambda host: host

    # Called at import time by seer_api.mcp.server (to render the record-type
    # schema description), so it must return a real value, not raise.
    # Mirrors seer-core's `RecordType::ALL_NAMES`, in its order.
    def _stub_record_types():
        return [
            "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA",
            "NAPTR", "DNSKEY", "DS", "CDS", "CDNSKEY", "TLSA", "SSHFP", "HTTPS",
            "SVCB", "ANY",
        ]

    stub.record_types = _stub_record_types

    # The binding's typed exceptions (seer-py `exceptions` module): the error
    # mapping in seer_api/errors.py and the MCP retry advice match on them.
    class SeerError(RuntimeError):
        pass

    stub.SeerError = SeerError
    for name in (
        "RateLimitedError",
        "WhoisServerNotFoundError",
        "DnsError",
        "UpstreamError",
        "LookupFailedError",
        "ParseError",
        "TlsError",
        "ConfigError",
    ):
        setattr(stub, name, type(name, (SeerError,), {}))

    # seer-core's shared contract. Called at import time by seer_api._core,
    # so these return real values. They mirror seer-core's `ErrorCategory`
    # and `contract` module; with the compiled bindings installed (as in CI)
    # the real ones are used instead.
    def _stub_error_status_table():
        return [
            (ValueError, 400),
            (TimeoutError, 504),
            (ConnectionError, 502),
            (stub.RateLimitedError, 429),
            (stub.WhoisServerNotFoundError, 404),
            (stub.DnsError, 502),
            (stub.UpstreamError, 502),
            (stub.LookupFailedError, 502),
            (stub.ParseError, 502),
            (stub.TlsError, 502),
            (stub.ConfigError, 500),
            (stub.SeerError, 500),
        ]

    def _stub_contract():
        return {
            "domain_max_length": 253,
            "nameserver_max_length": 512,
            "record_type_max_length": 10,
            "record_type_pattern": "^[A-Z0-9]+$",
            "message_max_length": 200,
            "tld_token_pattern": r"^\.?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
            "concurrency_default": 10,
            "concurrency_max": 50,
            "bulk_domains_max": 100,
            "heavy_slots": 8,
            "expiring_soon_days": 30,
            "audit_checks_max_length": 1024,
            "rate_limits": {"light": 60, "standard": 30, "moderate": 20, "heavy": 5},
        }

    def _stub_clean_message(msg):
        import re

        return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", msg)[:200]

    stub.error_status_table = _stub_error_status_table
    stub.contract = _stub_contract
    stub.clean_message = _stub_clean_message
    sys.modules["seer"] = stub


_install_seer_stub()


# These imports must come after _install_seer_stub(): importing seer_api.main
# pulls in the `seer` module, which must already be stubbed.
import copy  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from seer_api.main import app  # noqa: E402


@pytest.fixture
def client():
    return TestClient(app, base_url="http://localhost")


# What the DNS bindings return, exactly as seer-core pins it
# (`result_serializes_to_the_documented_shape` for `DnsQueryResult`,
# `trace_serializes_to_the_documented_shape` for `DnsTrace`). Tests that stub
# `seer.dig` / `seer.dns_trace` return these, so the routes and tools are
# exercised with the real result shapes.
_DIG_RESULT = {
    "name": "www.seer.test",
    "record_type": "A",
    "server": "1.1.1.1",
    "answered_locally": False,
    "status": "NOERROR",
    "flags": ["qr", "rd", "ra"],
    "answers": [
        {
            "name": "www.seer.test",
            "record_type": "CNAME",
            "ttl": 300,
            "data": {"record_type": "CNAME", "value": {"target": "edge.cdn.test."}},
        },
        {
            "name": "edge.cdn.test",
            "record_type": "A",
            "ttl": 300,
            "data": {"record_type": "A", "value": {"address": "192.0.2.7"}},
        },
    ],
    "authority": [],
    "wildcard": {
        "probe_name": "seer-probe-3f9a1c2e7b.seer.test",
        "present": False,
        "matches_answer": False,
    },
    "query_time_ms": 12,
}

_DNS_TRACE = {
    "name": "www.example.com",
    "record_type": "A",
    "hops": [
        {
            "zone": ".",
            "server": "a.root-servers.net.",
            "address": "198.41.0.4",
            "query_time_ms": 21,
            "status": "NOERROR",
            "authoritative": False,
            "referral_zone": "com.",
            "referral": ["a.gtld-servers.net."],
            "answers": [],
            "failed_servers": [],
        }
    ],
    "status": "NXDOMAIN",
    "answers": [],
    "error": None,
}


@pytest.fixture
def dig_result():
    """A ``seer.dig`` result (seer-core ``DnsQueryResult``): a CNAME chain."""
    return copy.deepcopy(_DIG_RESULT)


@pytest.fixture
def dns_trace_result():
    """A ``seer.dns_trace`` result (seer-core ``DnsTrace``)."""
    return copy.deepcopy(_DNS_TRACE)


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    """Start every test with empty rate-limit counters.

    The slowapi limiter (REST routes) and the MCP moving-window limiter (the
    /mcp gate and per-tool limits) are module-level, and every TestClient
    reports the same peer ("testclient"), so hits from one test would
    otherwise count against the next test's budget.
    """
    from seer_api import guards
    from seer_api.limiting import limiter
    from seer_api.mcp import server

    limiter.reset()
    # Tests that reload seer_api.main re-run its `@limiter.limit` decorators
    # (`/`, `/metrics`), which slowapi appends to the route's limit list under
    # the same name — N reloads count every request N times. Keep one.
    for name, limits in list(limiter._route_limits.items()):
        limiter._route_limits[name] = limits[:1]
    server._rate_limiter = None  # rebuilt, empty, on first use
    guards._mcp_rate_values = None  # SEER_RATE_LIMIT is re-read on first /mcp
    yield
