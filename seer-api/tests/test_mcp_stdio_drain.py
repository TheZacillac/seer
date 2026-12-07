"""A stdio client that closes stdin right after its requests still gets every answer.

The MCP SDK cancels handlers still running when the read stream ends, so
`printf '<initialize>\\n<initialized>\\n<tools/list>\\n' | seer-mcp` got
"-32000 Connection closed" (or nothing) for tools/list whenever stdin's EOF was
read before the handler finished.
`drain_on_eof` holds that EOF back until the requests already read are answered.
"""

from __future__ import annotations

import time

import anyio
from mcp.server import Server, ServerRequestContext
from mcp.shared.message import SessionMessage
from mcp.types import (
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCRequest,
    ListToolsResult,
    PaginatedRequestParams,
)

from seer_api.mcp._drain import drain_on_eof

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


def _answers(*, grace: float, extra: tuple[object, ...] = ()) -> list[tuple[object, str]]:
    """Send initialize + tools/list (+ extra), close the input at once, and
    return (id, "result" | "error") for each response written. tools/list
    takes 0.2 s."""

    async def go() -> list[tuple[object, str]]:
        server = Server("drain-test")

        async def slow_list_tools(
            _ctx: ServerRequestContext, _params: PaginatedRequestParams | None
        ) -> ListToolsResult:
            await anyio.sleep(0.2)
            return ListToolsResult(tools=[])

        server.add_request_handler("tools/list", PaginatedRequestParams, slow_list_tools)

        to_server, server_in = anyio.create_memory_object_stream[SessionMessage](16)
        server_out, from_server = anyio.create_memory_object_stream[SessionMessage](16)
        async with to_server:
            for message in (_INITIALIZE, _INITIALIZED, _LIST_TOOLS, *extra):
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
