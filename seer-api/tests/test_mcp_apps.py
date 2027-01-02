"""MCP Apps (`io.modelcontextprotocol/ui`): the interactive views.

A tool bound to a view carries ``_meta.ui.resourceUri``; the host reads that
``ui://`` resource and renders it in a sandboxed iframe, then hands it the
tool's result. These tests pin the server side of that contract and the
safety properties of the view's HTML, and (with node) the words the cards draw.
Their behavior in a browser is
not exercised here (no browser in CI).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import unicodedata
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS

from seer_api.mcp import server

_SSE_HEADERS = {"Accept": "application/json, text/event-stream"}
_AUDIT_VIEW = "ui://seer/audit.html"
_UI_DIR = Path(server.__file__).parent / "ui"


def _tools() -> dict:
    return {t.name: t for t in asyncio.run(server.list_tools())}


# --- Tool metadata ------------------------------------------------------------


# Which view each tool shows its result in. Every other tool has none.
_BOUND = {
    "seer_audit": _AUDIT_VIEW,
    "seer_lookup": "ui://seer/registration.html",
    "seer_info": "ui://seer/registration.html",
    "seer_whois": "ui://seer/registration.html",
    "seer_rdap_domain": "ui://seer/registration.html",
    "seer_posture": "ui://seer/posture.html",
    "seer_ssl": "ui://seer/certificate.html",
    "seer_status": "ui://seer/status.html",
    "seer_propagation": "ui://seer/propagation.html",
    "seer_dns_trace": "ui://seer/trace.html",
    "seer_delegation": "ui://seer/delegation.html",
    "seer_diff": "ui://seer/diff.html",
    **{
        f"seer_bulk_{op}": "ui://seer/bulk.html"
        for op in ("lookup", "whois", "dig", "status", "propagation", "info", "ssl", "availability")
    },
}


@pytest.mark.parametrize("name", sorted(_BOUND))
def test_tool_points_at_its_view(name):
    meta = _tools()[name].meta
    assert meta["ui"] == {"resourceUri": _BOUND[name]}
    # The flat key the spec deprecates, still read by hosts that predate
    # `_meta.ui`; the reference SDK sends both.
    assert meta["ui/resourceUri"] == _BOUND[name]


def test_tools_without_a_view_carry_no_meta():
    for name, tool in _tools().items():
        if name not in _BOUND:
            assert tool.meta is None, name


def test_every_bound_view_is_a_registered_resource():
    for name, tool in server._TOOLS.items():
        if tool.ui is not None:
            assert tool.ui in server._UI_RESOURCES, name


def test_every_view_is_used_by_a_tool():
    used = {tool.ui for tool in server._TOOLS.values()}
    assert set(server._UI_RESOURCES) <= used


# --- Resources ----------------------------------------------------------------


def test_resources_list_names_every_view():
    resources = asyncio.run(server.list_ui_resources())
    assert [str(r.uri) for r in resources] == list(server._UI_RESOURCES)
    for r in resources:
        assert r.mime_type == "text/html;profile=mcp-app"
        assert r.name and r.description


@pytest.mark.parametrize("uri", list(server._UI_RESOURCES))
def test_resources_read_serves_the_view(uri):
    result = asyncio.run(server.read_ui_resource(uri))
    (content,) = result.contents
    assert str(content.uri) == uri
    assert content.mime_type == "text/html;profile=mcp-app"
    assert content.text.lstrip().lower().startswith("<!doctype html>")
    # No `csp` key: the host applies the spec's restrictive default
    # (no outside connections or resources), which is all the view needs.
    assert content.meta == {"ui": {"prefersBorder": True}}


@pytest.mark.parametrize(
    "uri", ["ui://seer/nope.html", "ui://seer/../audit.html", "file:///etc/passwd", ""]
)
def test_resources_read_refuses_unknown_uris(uri):
    with pytest.raises(MCPError) as exc:
        asyncio.run(server.read_ui_resource(uri))
    assert exc.value.code == INVALID_PARAMS


def test_resource_templates_list_is_empty():
    # Advertising `resources` invites `resources/templates/list` too; the
    # views are fixed URIs, so the answer is an empty list, not -32601.
    assert asyncio.run(server.list_ui_resource_templates()) == []


def test_server_advertises_the_apps_extension():
    caps = server.mcp.get_capabilities()
    assert caps.extensions == {"io.modelcontextprotocol/ui": {}}
    assert caps.resources is not None


# --- The view's HTML ----------------------------------------------------------


@pytest.fixture(scope="module", params=list(server._UI_RESOURCES))
def view_html(request) -> str:
    return asyncio.run(server.read_ui_resource(request.param)).contents[0].text


@pytest.fixture(scope="module")
def audit_html() -> str:
    return asyncio.run(server.read_ui_resource(_AUDIT_VIEW)).contents[0].text


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_audit_card_tones_match_the_cli(audit_html):
    """Regression: the card showed B green and D amber, and Low findings in
    the info color, where the CLI shows B amber, D red and Low dim."""
    tone_fn = re.search(r"^function tone\(.*?^}$", audit_html, re.S | re.M).group(0)
    severity = re.search(r"^const SEVERITY_TONE = \{.*?^};$", audit_html, re.S | re.M).group(0)
    probe = f"""{tone_fn}
      {severity}
      console.log(JSON.stringify({{
        grades: ["A+", "A-", "B", "C+", "D", "F"].map(tone),
        low: SEVERITY_TONE.low,
      }}));
    """
    out = subprocess.run(
        ["node", "-e", probe], capture_output=True, text=True, timeout=30, check=True
    ).stdout
    assert json.loads(out.strip().splitlines()[-1]) == {
        "grades": ["success", "success", "warning", "warning", "danger", "danger"],
        "low": "muted",
    }


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_bulk_status_cell_matches_the_status_card():
    """Regression: the bulk table showed red "Down" for a site that only
    HTTPS failed on (plain HTTP answered), and every 4xx/5xx in red."""
    html = asyncio.run(server.read_ui_resource("ui://seer/bulk.html")).contents[0].text
    tone_fn = re.search(r"^function httpTone\(.*?^}$", html, re.S | re.M).group(0)
    cell = re.search(
        r'label: "HTTP", num: true,.*?cell: (\(d\) => .*?chip\("Down", "danger"\)\))', html, re.S
    ).group(1)
    probe = f"""{tone_fn}
      const el = (_tag, props, text) => [text, props.class];
      const chip = (text, tone) => [text, tone];
      const cell = {cell};
      console.log(JSON.stringify([
        {{ http_status: 200 }}, {{ http_status: 404 }}, {{ http_status: 503 }},
        {{ http_status: null, plain_http: {{ status: 200 }} }}, {{ http_status: null }},
      ].map(cell)));
    """
    out = subprocess.run(
        ["node", "-e", probe], capture_output=True, text=True, timeout=30, check=True
    ).stdout
    assert json.loads(out.strip().splitlines()[-1]) == [
        ["200", "tone success"],
        ["404", "tone warning"],
        ["503", "tone danger"],
        ["HTTPS failed", "warning"],
        ["Down", "danger"],
    ]


def test_every_view_file_holds_each_shared_marker_once():
    # The server pastes _common.css / _common.js in place of these, so every
    # view gets the one copy of the safe-text helpers and the host code.
    for view in server._UI_RESOURCES.values():
        source = (_UI_DIR / view.file).read_text(encoding="utf-8")
        for marker in server._UI_SHARED:
            assert source.count(marker) == 1, (view.file, marker)


def test_served_views_carry_the_shared_code(view_html):
    for marker in server._UI_SHARED:
        assert marker not in view_html
    assert "function line(" in view_html
    assert view_html.count("function line(") == 1


def test_views_warn_at_cores_expiring_soon_threshold(view_html):
    """Regression: the certificate, status, diff and bulk cards turned amber at
    14 days while every core report says "expiring soon" below 30. The one
    threshold comes from seer-core's contract; no view passes its own."""
    from seer_api._contract import EXPIRING_SOON_DAYS

    assert server._EXPIRING_SOON_MARKER not in view_html
    assert f"const EXPIRING_SOON_DAYS = {EXPIRING_SOON_DAYS};" in view_html
    assert not re.search(r"expiryTone\([^)]*,", view_html)


@pytest.mark.parametrize(
    "sink",
    [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        'setAttribute("on',
        "srcdoc",
    ],
)
def test_view_never_parses_remote_text_as_html(view_html, sink):
    # Every finding, evidence and reason string came from a registry, DNS
    # answer or web server: the view builds nodes and sets textContent only.
    assert sink not in view_html


def test_view_source_has_no_invisible_characters(view_html):
    # Bidi overrides, zero-width and other format characters are written as
    # \u escapes: raw, they reorder the source in editors and can be
    # stripped by tools without anyone noticing.
    hidden = sorted(
        {f"U+{ord(c):04X}" for c in view_html if unicodedata.category(c) in ("Cf", "Zl", "Zp")}
    )
    assert hidden == []


def test_view_strips_every_bidi_and_invisible_format_character(view_html):
    # The UNSAFE class must cover the bidi marks, embeddings, overrides and
    # isolates, and the zero-width and invisible-operator characters.
    unsafe = re.search(r"const UNSAFE = /\[(.*?)\]/g;", view_html).group(1)
    for needed in (
        r"\u061c",
        r"\u200b-\u200f",
        r"\u202a-\u202e",
        r"\u2060-\u2064",
        r"\u2066-\u2069",
        r"\ufeff",
    ):
        assert needed in unsafe, needed


def test_view_loads_nothing_from_outside(view_html):
    # Self-contained: the host's default CSP blocks every outside origin, and
    # a page that needed one would break in strict hosts.
    assert not re.search(r"<script[^>]*\bsrc=", view_html, re.I)
    assert not re.search(r"<link\b", view_html, re.I)
    assert not re.search(r"\b(?:src|href)\s*=\s*[\"']?(?:https?:)?//", view_html, re.I)
    assert "@import" not in view_html
    assert "fetch(" not in view_html
    assert "XMLHttpRequest" not in view_html


def test_view_only_trusts_messages_from_its_host(view_html):
    assert "event.source !== window.parent" in view_html


def test_view_reads_the_payload_after_the_preamble(view_html):
    # The view drops the result's first line (the untrusted-data marker) and
    # parses the rest as JSON; that holds while the marker is one line.
    assert server.UNTRUSTED_PREAMBLE.endswith("\n")
    assert server.UNTRUSTED_PREAMBLE.count("\n") == 1
    assert server.UNTRUSTED_PREAMBLE.startswith("[TOOL RESULT")
    assert '"[TOOL RESULT"' in view_html


# --- Over the HTTP transport --------------------------------------------------


def _parse_sse(text: str) -> dict:
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[len("data: ") :])
    raise AssertionError(f"no SSE data frame in response: {text!r}")


@pytest.fixture
def client():
    from seer_api.main import app

    with TestClient(app, base_url="http://localhost") as c:
        yield c


def test_view_is_served_over_http(client):
    def rpc(method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        resp = client.post("/mcp", json=body, headers=_SSE_HEADERS)
        assert resp.status_code == 200
        return _parse_sse(resp.text)

    rpc(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {
                "extensions": {
                    "io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}
                }
            },
            "clientInfo": {"name": "pytest", "version": "0"},
        },
    )

    listed = rpc("resources/list")["result"]["resources"]
    assert [r["uri"] for r in listed] == list(server._UI_RESOURCES)

    read = rpc("resources/read", {"uri": _AUDIT_VIEW})["result"]["contents"][0]
    assert read["mimeType"] == "text/html;profile=mcp-app"
    assert read["_meta"] == {"ui": {"prefersBorder": True}}
    assert read["text"].lstrip().lower().startswith("<!doctype html>")

    templates = rpc("resources/templates/list")
    assert templates["result"]["resourceTemplates"] == []

    missing = rpc("resources/read", {"uri": "ui://seer/nope.html"})
    assert missing["error"]["code"] == INVALID_PARAMS


def test_extension_is_advertised_on_discover(client):
    # `capabilities.extensions` is in the 2026-07-28 schema only: the SDK
    # leaves it out of an older initialize result, and hosts on those
    # versions find the views through the tools' `_meta`.
    method = "server/discover"
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "0"},
                }
            },
        },
        headers={**_SSE_HEADERS, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method},
    )
    assert resp.status_code == 200
    caps = resp.json()["result"]["capabilities"]
    assert caps["extensions"] == {"io.modelcontextprotocol/ui": {}}
    assert "resources" in caps


def test_view_asks_the_chat_with_seer_values_only(audit_html):
    # "Ask about this" sends a message with the user's authority: built from
    # the finding id and checked names, never the remote title or evidence.
    start = audit_html.index("function question(")
    body = audit_html[start : audit_html.index("\n}\n", start)]
    assert "finding.id" in body
    assert "finding.title" not in body
    assert "finding.evidence" not in body
    assert "finding.remediation" not in body


@pytest.mark.parametrize("uri", [u for u in server._UI_RESOURCES if u != _AUDIT_VIEW])
def test_read_only_cards_send_nothing_to_the_chat(uri):
    # Only the audit view asks the chat (with Seer-controlled values, above)
    # or calls a tool again; the other cards only draw what they were given.
    html = asyncio.run(server.read_ui_resource(uri)).contents[0].text
    assert "ui/message" not in html
    assert '"tools/call"' not in html


def _card(view: str, payload) -> str:
    """The card `view` draws for `payload`, as text with pills as `[text|tone]`."""
    # CI's image ships node; there, its absence is a failure, not a skip.
    if shutil.which("node") is None and not os.environ.get("CI"):
        pytest.skip("needs node")
    html = asyncio.run(server.read_ui_resource(f"ui://seer/{view}.html")).contents[0].text
    done = subprocess.run(
        ["node", str(Path(__file__).with_name("card_text.js"))],
        input=json.dumps({"html": html, "payload": payload}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


_INFO = {
    "domain": "x.example",
    "source": "rdap",
    "registrar": "Example Registrar",
    "expiration_date": None,
    "nameservers": [],
    "status": [],
    "whois_server": None,
    "rdap_url": None,
    "registrar_abuse_email": "abuse@registrar.example",
}
_AVAILABLE_INFO = {**_INFO, "source": "available", "registrar": None}


@pytest.mark.parametrize(
    ("view", "payload", "shown", "hidden"),
    [
        # `is_valid` is the dates alone, and an unread CAA is not an absent one.
        (
            "certificate",
            {
                "domain": "self-signed.example",
                "is_valid": True,
                "hostname_verified": True,
                "days_until_expiry": 100,
                "san_names": [],
                "chain": [],
                "warnings": [],
                "caa": {
                    "records": [],
                    "has_policy": False,
                    "lookup_failed": True,
                    "issuer_match": "indeterminate",
                },
            },
            ["[In date|success]", "[CAA lookup failed|warning]"],
            ["Trusted", "No CAA policy"],
        ),
        # seer_info with no expiry was read as plain WHOIS.
        ("registration", _INFO, ["abuse@registrar.example"], ["from WHOIS"]),
        (
            "registration",
            {**_AVAILABLE_INFO, "availability_verdict": "available"},
            ["[Not registered|success]"],
            [],
        ),
        (
            "registration",
            {**_AVAILABLE_INFO, "availability_verdict": "likely_registered"},
            ["[Unknown|muted]"],
            ["Not registered"],
        ),
        (
            "registration",
            {**_AVAILABLE_INFO, "availability_verdict": "blocked"},
            ["[Blocked|warning]"],
            ["Not registered"],
        ),
        (
            "registration",
            {
                "source": "rdap",
                "data": {
                    "objectClassName": "domain",
                    "ldhName": "x.example",
                    "entities": [],
                    "events": [],
                },
                "whois_fallback": {
                    "domain": "x.example",
                    "registrar": "Real Registrar",
                    "nameservers": [],
                    "status": [],
                    "whois_server": "whois.example",
                },
            },
            ["Real Registrar"],
            ["not published"],
        ),
        (
            "status",
            {
                "domain": "x.example",
                "http_status": 200,
                "dns_resolution": None,
                "errors": [{"check": "dns", "message": "timed out"}],
            },
            ["[Not known|muted]"],
            ["[No|danger]"],
        ),
        (
            "diff",
            {
                "domain_a": "a.example",
                "domain_b": "b.example",
                "registration": {},
                "dns": {},
                "ssl": {},
                "errors": ["a.example: ssl check failed: refused"],
            },
            ["No differences in what could be checked"],
            ["Every compared field matches"],
        ),
        (
            "diff",
            {
                "domain_a": "a.example",
                "domain_b": "b.example",
                "registration": {"registrar": ["One", "Two"]},
                "dns": {},
                "ssl": {"issuer": [None, "CA"], "days_remaining": [None, 60]},
                "errors": ["a.example: ssl check failed: refused"],
            },
            ["1 field differs"],
            ["fields differ"],
        ),
        # Read from registry RDAP, nothing was probed (API-4).
        (
            "delegation",
            {
                "domain": "x.example",
                "parent_zone": "example",
                "source": "registry-rdap",
                "delegated_ns": ["ns1.x.example"],
                "zone_ns": ["ns1.x.example"],
                "in_sync": True,
                "lame": [],
                "nameserver_addresses": [{"host": "ns1.x.example", "addresses": ["192.0.2.1"]}],
            },
            ["no nameserver was probed", "In registry", "Not probed"],
            ["every probed nameserver", "In .example", "[OK|success]"],
        ),
    ],
)
def test_cards_never_say_more_than_seer_checked(view, payload, shown, hidden):
    card = _card(view, payload)
    for text in shown:
        assert text in card, card
    for text in hidden:
        assert text not in card, card


def test_bulk_table_tells_unregistered_names_apart_and_prints_txt_once():
    def lookup(domain, **data):
        found = {"domain": domain, "confidence": "medium", "method": "dns_present", **data}
        return {
            "operation": {"type": "lookup", "domain": domain},
            "success": True,
            "data": {"type": "lookup", "data": {"source": "available", "data": found}},
        }

    card = _card(
        "bulk",
        [
            lookup("taken.example", available=False),
            lookup("blocked.example", available=False, block={"service": "x"}),
            lookup("free.example", available=True),
        ],
    )
    for text in ("[Unknown|muted]", "[Blocked|warning]", "[Not registered|success]"):
        assert card.count(text) == 1, card

    spf = "v=spf1 -all"
    record = {"record_type": "TXT", "value": {"text": spf, "strings": [spf]}}
    row = {"name": "t.example", "record_type": "TXT", "ttl": 1, "data": record}
    card = _card(
        "bulk",
        [
            {
                "operation": {"type": "dns", "domain": "t.example"},
                "success": True,
                "data": {"type": "dns", "data": [row]},
            }
        ],
    )
    assert card.count(spf) == 1, card

    # A nested record field (HTTPS params) passes line() too: no U+202E,
    # and it reads as dig writes it, not as JSON (API-5).
    params = [{"key": "alpn", "value": "h3\u202egnp.exe"}, {"key": "no-default-alpn", "value": ""}]
    https = {"record_type": "HTTPS", "value": {"priority": 1, "target": ".", "params": params}}
    row = {"name": "t.example", "record_type": "HTTPS", "ttl": 1, "data": https}
    card = _card(
        "bulk",
        [
            {
                "operation": {"type": "dns", "domain": "t.example"},
                "success": True,
                "data": {"type": "dns", "data": [row]},
            }
        ],
    )
    assert "1 . alpn=h3gnp.exe no-default-alpn" in card, card
    assert "\u202e" not in card and '"key"' not in card, card
