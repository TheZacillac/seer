"""A stdio client that closes stdin right after its requests still gets every answer.

The MCP SDK cancels handlers still running when the read stream ends, so
`printf '<initialize>\\n<initialized>\\n<tools/list>\\n' | seer-mcp` got
"-32000 Connection closed" (or nothing) for tools/list whenever stdin's EOF was
read before the handler finished.
`drain_on_eof` holds that EOF back until the requests already read are answered.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import anyio
import pytest
from mcp.client.stdio import PROCESS_TERMINATION_TIMEOUT
from mcp.server import Server, ServerRequestContext
from mcp.shared.message import SessionMessage
from mcp.types import (
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCRequest,
    ListToolsResult,
    PaginatedRequestParams,
)

from seer_api.mcp._drain import DRAIN_ENV, drain_grace, drain_on_eof

_INITIALIZE = JSONRPCRequest(
    jsonrpc="2.0",
    id=1,
    method="initialize",
    params={
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
)
_INITIALIZED = JSONRPCNotification(jsonrpc="2.0", method="notifications/initialized")
_LIST_TOOLS = JSONRPCRequest(jsonrpc="2.0", id=2, method="tools/list")


def _answers(
    *, grace: float, requests: tuple[object, ...] = (_LIST_TOOLS,), extra: tuple[object, ...] = ()
) -> list[tuple[object, str]]:
    """Send initialize + `requests` (+ extra), close the input at once, and
    return (id, "result" | "error") for each response written. The n-th
    tools/list call takes 0.2 * n s."""

    async def go() -> list[tuple[object, str]]:
        server = Server("drain-test")
        calls = 0

        async def slow_list_tools(
            _ctx: ServerRequestContext, _params: PaginatedRequestParams | None
        ) -> ListToolsResult:
            nonlocal calls
            calls += 1
            await anyio.sleep(0.2 * calls)
            return ListToolsResult(tools=[])

        server.add_request_handler("tools/list", PaginatedRequestParams, slow_list_tools)

        to_server, server_in = anyio.create_memory_object_stream[SessionMessage](16)
        server_out, from_server = anyio.create_memory_object_stream[SessionMessage](16)
        async with to_server:
            for message in (_INITIALIZE, _INITIALIZED, *requests, *extra):
                await to_server.send(SessionMessage(message))
        # The input is closed before the server has read a single message.

        read, write = drain_on_eof(server_in, server_out, grace=grace)
        with anyio.fail_after(5):
            await server.run(read, write, server.create_initialization_options())

        answers = []
        async with from_server:
            async for sent in from_server:
                kind = "error" if isinstance(sent.message, JSONRPCError) else "result"
                answers.append((sent.message.id, kind))
        return answers

    return anyio.run(go)


def test_requests_read_before_eof_are_answered():
    assert _answers(grace=5) == [(1, "result"), (2, "result")]


def test_without_drain_the_sdk_drops_the_unfinished_request():
    # Pins the SDK behaviour this module exists for: the handler is cancelled
    # and the client gets "Connection closed". If this starts failing, the SDK
    # drains on its own and `drain_on_eof` can go.
    assert _answers(grace=0) == [(1, "result"), (2, "error")]


def test_grace_period_bounds_the_wait():
    # tools/list needs 0.2 s; a 0.05 s grace gives up and lets the SDK cancel it.
    assert _answers(grace=0.05) == [(1, "result"), (2, "error")]


def test_a_cancelled_request_is_not_waited_for():
    cancel = JSONRPCNotification(
        jsonrpc="2.0",
        method="notifications/cancelled",
        params={"requestId": 2, "reason": "test"},
    )
    started = time.monotonic()
    _answers(grace=5, extra=(cancel,))
    assert time.monotonic() - started < 2, "EOF waited for a request the client cancelled"


def test_a_cancel_naming_a_string_id_as_an_int_is_not_waited_for():
    # The SDK correlates "2" and 2 as one id (coerce_request_id): it cancels
    # the request and writes nothing, so the drain must not wait for "2".
    list_tools = JSONRPCRequest(jsonrpc="2.0", id="2", method="tools/list")
    cancel = JSONRPCNotification(
        jsonrpc="2.0",
        method="notifications/cancelled",
        params={"requestId": 2, "reason": "test"},
    )
    started = time.monotonic()
    _answers(grace=5, requests=(list_tools,), extra=(cancel,))
    assert time.monotonic() - started < 2, "EOF waited for a request the client cancelled"


def test_a_response_with_a_coerced_id_closes_the_request():
    # A response is matched the same way: "2" answered as "2" still counts.
    list_tools = JSONRPCRequest(jsonrpc="2.0", id="2", method="tools/list")
    assert _answers(grace=5, requests=(list_tools,)) == [(1, "result"), ("2", "result")]


def test_a_reused_id_waits_for_every_request_carrying_it():
    # The SDK runs both requests; the first answer must not release the EOF
    # while the second (0.4 s) is still running.
    assert _answers(grace=5, requests=(_LIST_TOOLS, _LIST_TOOLS)) == [
        (1, "result"),
        (2, "result"),
        (2, "result"),
    ]


def test_default_grace_ends_before_an_sdk_client_escalates(monkeypatch):
    # Closing stdin is how an MCP host shuts a stdio server down; the SDK's
    # client then waits PROCESS_TERMINATION_TIMEOUT before killing it. The
    # default drain must end inside that, so a host that quits mid-call still
    # sees a clean exit.
    monkeypatch.delenv(DRAIN_ENV, raising=False)
    assert 0 < drain_grace() < PROCESS_TERMINATION_TIMEOUT


@pytest.mark.parametrize(("raw", "expected"), [("0", 0), ("-5", 0), ("120", 120), ("99999", 300)])
def test_drain_grace_is_clamped(monkeypatch, raw, expected):
    monkeypatch.setenv(DRAIN_ENV, raw)
    assert drain_grace() == expected


# `seer-mcp` (server.run) with seer.lookup taking 30 s, fed initialize and one
# seer_lookup call, then EOF.
_SLOW_SERVER = """
import sys, time
sys.path.insert(0, sys.argv[1])
import tests.conftest  # installs the seer stub when the bindings are not built
import seer
seer.lookup = lambda _domain: time.sleep(30)
from seer_api.mcp.server import run
run()
"""


@pytest.mark.parametrize("stdout_closed", [False, True])
def test_the_server_exits_without_waiting_for_a_cancelled_call(stdout_closed):
    """Regression: the cancelled call's dispatch thread kept the process
    alive until the call ended, though its answer could not be delivered. A
    host that is gone altogether has closed its end of stdout as well."""
    call = JSONRPCRequest(
        jsonrpc="2.0",
        id=2,
        method="tools/call",
        params={"name": "seer_lookup", "arguments": {"domain": "example.com"}},
    )
    stdin = "".join(
        json.dumps(m.model_dump(mode="json", exclude_none=True)) + "\n"
        for m in (_INITIALIZE, _INITIALIZED, call)
    )
    started = time.monotonic()
    server = subprocess.Popen(
        [sys.executable, "-c", _SLOW_SERVER, str(Path(__file__).resolve().parents[1])],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "SEER_MCP_DRAIN_SECONDS": "0"},
    )
    with server:
        if stdout_closed:
            server.stdout.close()
            server.stdout = None
        out, err = server.communicate(stdin, timeout=25)
    assert time.monotonic() - started < 15, "the exit waited for the cancelled call"
    if not stdout_closed:
        assert server.returncode == 0, err
        assert '"id":1' in out.replace(" ", "")
