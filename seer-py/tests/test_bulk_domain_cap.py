"""The bulk_* bindings must cap the number of domains (issue #58).

The binding is the real trust boundary for direct seer-py and MCP callers, and
its cap is the one seer-api reads from ``seer.contract()``. An oversized
list must be rejected with ValueError *before* any lookups run, so these tests
are hermetic (no network).
"""

import pytest

import seer

MAX_BULK_DOMAINS = seer.contract()["bulk_domains_max"]


def _too_many():
    return [f"d{i}.example" for i in range(MAX_BULK_DOMAINS + 1)]


@pytest.mark.parametrize(
    "func",
    [
        seer.bulk_lookup,
        seer.bulk_whois,
        seer.bulk_dig,
        seer.bulk_status,
        seer.bulk_ssl,
        seer.bulk_propagation,
        seer.bulk_availability,
        seer.bulk_info,
    ],
)
def test_bulk_rejects_too_many_domains(func):
    with pytest.raises(ValueError):
        func(_too_many())


def test_bulk_accepts_under_limit():
    # An under-limit list must pass the cap guard. An empty list does no network
    # work, so this stays hermetic while still exercising the guard's happy path.
    result = seer.bulk_dig([])
    assert result is not None
