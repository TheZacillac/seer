"""Answer every request a stdio client sent before closing its input.

When the read stream ends, the MCP SDK's dispatcher cancels the handlers that
are still running (`JSONRPCDispatcher.run`: "otherwise the task-group join
waits on handlers whose callers are already gone"). Over stdio, though, EOF on
stdin only means the client has nothing more to *send*: a client that writes
its requests and closes stdin (`printf ... | seer-mcp`, a one-shot health
check, a shell pipeline) is still reading stdout. It loses whichever answers
were not written before the EOF was read, so the result depends on timing.

`drain_on_eof` wraps the stdio stream pair. It counts the requests read and the
responses written, and holds the EOF back until every request has been
answered (or cancelled by the client), for at most `grace` seconds. After that
the EOF goes through and the SDK cancels whatever is left, as before.
"""

from __future__ import annotations

import logging
from types import TracebackType
from typing import Any

import anyio
from mcp.shared.message import SessionMessage
from mcp.types import JSONRPCError, JSONRPCNotification, JSONRPCRequest, JSONRPCResponse

logger = logging.getLogger(__name__)


class _InFlight:
    """Ids of the requests read and not yet answered."""

    def __init__(self) -> None:
        self._ids: set[Any] = set()
        self._idle: anyio.Event | None = None

    def __len__(self) -> int:
        return len(self._ids)

    def opened(self, request_id: Any) -> None:
        self._ids.add(request_id)

    def closed(self, request_id: Any) -> None:
        self._ids.discard(request_id)
        if not self._ids and self._idle is not None:
            self._idle.set()

    async def wait_idle(self, timeout: float) -> bool:
        """Wait until nothing is in flight; False if `timeout` ran out first."""
        if self._ids:
            self._idle = anyio.Event()
            with anyio.move_on_after(timeout):
                await self._idle.wait()
        return not self._ids


class _DrainingReadStream:
    """Read side: records each request; delays EOF until all are answered."""

    def __init__(self, inner: Any, in_flight: _InFlight, grace: float) -> None:
        self._inner = inner
        self._in_flight = in_flight
        self._grace = grace

    @property
    def last_context(self) -> Any:
        # The SDK reads the sender's context off the stream by duck typing.
        return getattr(self._inner, "last_context", None)

    async def receive(self) -> Any:
        try:
            item = await self._inner.receive()
        except anyio.EndOfStream:
            if not await self._in_flight.wait_idle(self._grace):
                logger.warning(
                    "stdin closed; %d request(s) still unanswered after %gs are cancelled",
                    len(self._in_flight),
                    self._grace,
                )
            raise
        if isinstance(item, SessionMessage):
            message = item.message
            if isinstance(message, JSONRPCRequest):
                self._in_flight.opened(message.id)
            elif (
                isinstance(message, JSONRPCNotification)
                and message.method == "notifications/cancelled"
                and isinstance(message.params, dict)
            ):
                # A cancelled request gets no response, so stop waiting for it.
                self._in_flight.closed(message.params.get("requestId"))
        return item

    def __aiter__(self) -> _DrainingReadStream:
        return self

    async def __anext__(self) -> Any:
        try:
            return await self.receive()
        except anyio.EndOfStream:
            raise StopAsyncIteration from None

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def __aenter__(self) -> _DrainingReadStream:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()


class _AnsweringWriteStream:
    """Write side: marks a request answered once its response is sent."""

    def __init__(self, inner: Any, in_flight: _InFlight) -> None:
        self._inner = inner
        self._in_flight = in_flight

    async def send(self, item: Any, /) -> None:
        await self._inner.send(item)
        if isinstance(item, SessionMessage) and isinstance(
            item.message, (JSONRPCResponse, JSONRPCError)
        ):
            self._in_flight.closed(item.message.id)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def __aenter__(self) -> _AnsweringWriteStream:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()


def drain_on_eof(read_stream: Any, write_stream: Any, *, grace: float) -> tuple[Any, Any]:
    """Wrap a stdio stream pair so EOF waits up to `grace` seconds for the
    requests already read to be answered. `grace <= 0` returns the pair as is."""
    if grace <= 0:
        return read_stream, write_stream
    in_flight = _InFlight()
    return (
        _DrainingReadStream(read_stream, in_flight, grace),
        _AnsweringWriteStream(write_stream, in_flight),
    )
