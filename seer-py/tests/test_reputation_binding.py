"""Real-binding tests for seer.blocklist and seer.routing.

Both make live DNS (and, for routing, HTTPS) requests, so the hermetic
tests cover the binding surface only: the callables are exported, and
invalid input raises ValueError before any network I/O.
"""

import pytest

import seer

BINDINGS = ["blocklist", "routing"]


@pytest.mark.parametrize("name", BINDINGS)
def test_binding_is_exported(name):
    assert callable(getattr(seer, name))
    assert name in seer.__all__


@pytest.mark.parametrize("name", BINDINGS)
@pytest.mark.parametrize("bad", ["", "no-dots", "not a domain!!", "..double.dot"])
def test_invalid_domain_raises_value_error(name, bad):
    with pytest.raises(ValueError):
        getattr(seer, name)(bad)


@pytest.mark.live
def test_blocklist_live_report_shape():
    report = seer.blocklist("example.com")
    assert report["domain"] == "example.com"
    assert isinstance(report["listed"], bool)
    assert report["listed"] == bool(report["listings"])


@pytest.mark.live
def test_routing_live_report_shape():
    report = seer.routing("example.com")
    assert report["domain"] == "example.com"
    for address in report["addresses"]:
        assert address["rpki"] in {"valid", "invalid", "not-found", "unknown"}
