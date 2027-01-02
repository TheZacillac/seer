"""Real-binding tests for seer.audit.

The audit makes live DNS and HTTPS requests, so the end-to-end test is
live-gated. The hermetic tests cover the binding surface: the callable is
exported, and invalid input raises ValueError before any network I/O.
"""

import pytest

import seer


def test_audit_is_exported():
    assert callable(seer.audit)
    assert "audit" in seer.__all__


@pytest.mark.parametrize("bad", ["", "no-dots", "not a domain!!", "..double.dot"])
def test_audit_invalid_domain_raises_value_error(bad):
    # InvalidDomain maps to PyValueError via seer_err_to_py; validation runs
    # before any network I/O, so this stays hermetic.
    with pytest.raises(ValueError):
        seer.audit(bad)


@pytest.mark.live
def test_audit_live_report_shape():
    report = seer.audit("example.com")
    assert report["domain"] == "example.com"
    assert [c["category"] for c in report["categories"]] == [
        "email",
        "web",
        "tls",
        "dns",
        "takeover",
        "registration",
    ]
    assert isinstance(report["passed"], bool)
    for finding in report["findings"]:
        assert finding["severity"] in {"critical", "high", "medium", "low", "info"}
        assert finding["id"].count(".") == 2


def test_audit_unknown_format_raises_before_any_io():
    with pytest.raises(ValueError, match="format"):
        seer.audit("example.com", format="html")


def test_audit_accepts_json_as_the_default_format():
    # REST and MCP call the default "json"; here it was a format ValueError.
    # The bad domain's error now comes first, so this stays hermetic.
    with pytest.raises(ValueError, match=r"(?i)domain"):
        seer.audit("not a domain!!", format="json")
    with pytest.raises(ValueError, match="format"):
        seer.audit("example.com", format="xml")


def test_audit_unknown_check_name_raises_before_any_io():
    # Selector validation runs before the first probe.
    with pytest.raises(ValueError, match="unknown audit check"):
        seer.audit("example.com", skip=["tls.cypher"])


@pytest.mark.live
def test_audit_live_selection_and_exports():
    report = seer.audit("example.com", only=["tls"], third_party=False)
    ran = {r["check"] for r in report["runs"] if r["status"] == "ran"}
    assert ran and all(check.startswith("tls.") for check in ran)
    sarif = seer.audit("example.com", only=["tls"], format="sarif")
    assert sarif["version"] == "2.1.0"
    junit = seer.audit("example.com", only=["tls"], format="junit")
    assert junit.startswith("<?xml")
