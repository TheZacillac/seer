"""MCP Apps (`io.modelcontextprotocol/ui`): the interactive views.

A tool bound to a view carries ``_meta.ui.resourceUri``; the host reads that
``ui://`` resource and renders it in a sandboxed iframe, then hands it the
tool's result. These tests pin the server side of that contract and the
safety properties of the view's HTML. The view's behavior in a browser is
not exercised here (no browser in CI).
"""

from __future__ import annotations

import asyncio
import json
import re
import unicodedata

import pytest
from fastapi.testclient import TestClient
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS

from seer_api.mcp import server

_SSE_HEADERS = {"Accept": "application/json, text/event-stream"}
_AUDIT_VIEW = "ui://seer/audit.html"


def _tools() -> dict:
    return {t.name: t for t in asyncio.run(server.list_tools())}


# --- Tool metadata ------------------------------------------------------------


def test_audit_tool_points_at_its_view():
    meta = _tools()["seer_audit"].meta
    assert meta["ui"] == {"resourceUri": _AUDIT_VIEW}
    # The flat key the spec deprecates, still read by hosts that predate
    # `_meta.ui`; the reference SDK sends both.
    assert meta["ui/resourceUri"] == _AUDIT_VIEW


def test_tools_without_a_view_carry_no_meta():
    for name, tool in _tools().items():
        if name != "seer_audit":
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


def test_resources_read_serves_the_view():
    result = asyncio.run(server.read_ui_resource(_AUDIT_VIEW))
    (content,) = result.contents
    assert str(content.uri) == _AUDIT_VIEW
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


@pytest.fixture(scope="module")
def audit_html() -> str:
    return asyncio.run(server.read_ui_resource(_AUDIT_VIEW)).contents[0].text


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
def test_view_never_parses_remote_text_as_html(audit_html, sink):
    # Every finding, evidence and reason string came from a registry, DNS
    # answer or web server: the view builds nodes and sets textContent only.
    assert sink not in audit_html


def test_view_source_has_no_invisible_characters(audit_html):
    # Bidi overrides, zero-width and other format characters are written as
    # \u escapes: raw, they reorder the source in editors and can be
    # stripped by tools without anyone noticing.
    hidden = sorted(
        {f"U+{ord(c):04X}" for c in audit_html if unicodedata.category(c) in ("Cf", "Zl", "Zp")}
    )
    assert hidden == []


def test_view_strips_every_bidi_and_invisible_format_character(audit_html):
    # The UNSAFE class must cover the bidi marks, embeddings, overrides and
    # isolates, and the zero-width and invisible-operator characters.
    unsafe = re.search(r"const UNSAFE = /\[(.*?)\]/g;", audit_html).group(1)
    for needed in (
        r"\u061c",
        r"\u200b-\u200f",
        r"\u202a-\u202e",
        r"\u2060-\u2064",
        r"\u2066-\u2069",
        r"\ufeff",
    ):
        assert needed in unsafe, needed


def test_view_loads_nothing_from_outside(audit_html):
    # Self-contained: the host's default CSP blocks every outside origin, and
    # a page that needed one would break in strict hosts.
    assert not re.search(r"<script[^>]*\bsrc=", audit_html, re.I)
    assert not re.search(r"<link\b", audit_html, re.I)
    assert not re.search(r"\b(?:src|href)\s*=\s*[\"']?(?:https?:)?//", audit_html, re.I)
    assert "@import" not in audit_html
    assert "fetch(" not in audit_html
    assert "XMLHttpRequest" not in audit_html


def test_view_only_trusts_messages_from_its_host(audit_html):
    assert "event.source !== window.parent" in audit_html


def test_view_reads_the_payload_after_the_preamble(audit_html):
    # The view drops the result's first line (the untrusted-data marker) and
    # parses the rest as JSON; that holds while the marker is one line.
    assert server.UNTRUSTED_PREAMBLE.endswith("\n")
    assert server.UNTRUSTED_PREAMBLE.count("\n") == 1
    assert server.UNTRUSTED_PREAMBLE.startswith("[TOOL RESULT")
    assert '"[TOOL RESULT"' in audit_html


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
    assert [r["uri"] for r in listed] == [_AUDIT_VIEW]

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
