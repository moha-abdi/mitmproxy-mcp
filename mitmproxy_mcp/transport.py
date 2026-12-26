"""How MCP clients reach the server.

HTTP is the normal transport. One port, open only on this machine, serves:

- /mcp     Streamable HTTP, what current MCP clients speak
- /sse     the older SSE transport, kept for existing client configs
- /health  says which mitmproxy this is

stdio is for the bridge (`mitmproxy-mcp connect`), and for clients that launch
mitmdump themselves.
"""

import asyncio
import contextlib
import errno
import ipaddress
import logging
import os
import socket
import threading
from collections.abc import Callable, Iterator, Sequence
from typing import Any, cast

import anyio
import uvicorn
from mcp.server import Server
from mcp.server.sse import SseServerTransport
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import (
    TransportSecurityMiddleware,
    TransportSecuritySettings,
)
from mcp.shared.message import SessionMessage
from mcp.types import JSONRPCRequest
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from starlette.types import Message, Receive, Scope, Send

logger = logging.getLogger(__name__)

DEFAULT_PORT = 9011

# How many ports after the requested one to try before taking any free one.
PORT_ATTEMPTS = 20

# A call can carry the body of an upload. The SDK would refuse more than 4 MB.
MAX_CALL_SIZE = 50 * 1024 * 1024

# Any website can make a browser send requests to localhost. Only accept those
# that were addressed to localhost, and that no other site's page started.
_LOCALHOST = ("127.0.0.1", "localhost", "[::1]")
_LOCAL_ONLY = TransportSecuritySettings(
    allowed_hosts=[*_LOCALHOST, *(f"{host}:*" for host in _LOCALHOST)],
    allowed_origins=[
        f"http://{host}{port}" for host in _LOCALHOST for port in ("", ":*")
    ],
)
_security = TransportSecurityMiddleware(_LOCAL_ONLY)


def _address(name: Sequence[Any]) -> tuple[str, int]:
    """A socket name as (ip, port), the same for both ends of a connection."""
    ip = ipaddress.ip_address(name[0].partition("%")[0])
    return str(getattr(ip, "ipv4_mapped", None) or ip), name[1]


def _listen(family: socket.AddressFamily, host: str, port: int) -> socket.socket:
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if os.name == "posix":
            # Allows a quick restart on the same port. On Windows the same flag
            # would let two processes share the port.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, port))
        # Listen now, so clients can connect as soon as the port is announced.
        sock.listen(128)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


def _listen_on_localhost(port: int) -> list[socket.socket]:
    sockets = [_listen(socket.AF_INET, "127.0.0.1", port)]
    # "localhost" can also mean ::1, and some clients only try that.
    try:
        sockets.append(_listen(socket.AF_INET6, "::1", sockets[0].getsockname()[1]))
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            sockets[0].close()
            raise
        logger.debug("not listening on ::1: %s", e)
    return sockets


def open_port(port: int) -> list[socket.socket]:
    """Listen on `port`. If it is taken, use the next free one instead."""
    for candidate in range(port, min(port + PORT_ATTEMPTS, 65536)):
        with contextlib.suppress(OSError):
            return _listen_on_localhost(candidate)
    return _listen_on_localhost(0)


class _EmbeddedServer(uvicorn.Server):
    """uvicorn that leaves Ctrl+C and SIGTERM to mitmproxy."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


class _SseEndpoint:
    """GET /sse: one MCP session per connection."""

    def __init__(self, server: Server[Any], transport: SseServerTransport) -> None:
        self._server = server
        self._transport = transport

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # connect_sse checks this too, but raises after it has refused.
        refused = await _security.validate_request(Request(scope))
        if refused is not None:
            return await refused(scope, receive, send)

        async with self._transport.connect_sse(scope, receive, send) as streams:
            incoming, outgoing = streams
            await self._server.run(
                incoming, outgoing, self._server.create_initialization_options()
            )


class HttpEndpoint:
    """Serves MCP over HTTP inside an event loop that is already running."""

    def __init__(self, server: Server[Any], describe: Callable[[], Any]) -> None:
        """`describe` returns what /health reports."""

        async def health(request: Request) -> Any:
            refused = await _security.validate_request(request)
            return refused or JSONResponse(describe())

        transport = SseServerTransport(
            "/messages/",
            security_settings=_LOCAL_ONLY,
            max_request_body_size=MAX_CALL_SIZE,
        )
        # Stateless: every request stands alone, so clients don't notice when
        # mitmproxy restarts. With json_response, the SDK would not cancel a call
        # when its client hangs up.
        app = server.streamable_http_app(
            stateless_http=True,
            json_response=False,
            max_request_body_size=MAX_CALL_SIZE,
            transport_security=_LOCAL_ONLY,
            custom_starlette_routes=[
                Route("/health", health),
                Route("/sse", _SseEndpoint(server, transport), methods=["GET"]),
                Mount("/messages/", app=transport.handle_post_message),  # type: ignore[list-item]
            ],
        )
        self._app = app
        self._sessions = server.session_manager
        self._requests: set[anyio.CancelScope] = set()
        self._proxied: set[tuple[str, int]] = set()

        async def handle(scope: Scope, receive: Receive, send: Send) -> None:
            if _address(scope["client"]) in self._proxied:
                refusal = PlainTextResponse(
                    "The MCP server can't be used through the proxy. "
                    "Connect to it directly, for example with NO_PROXY=127.0.0.1.\n",
                    status_code=403,
                )
                return await refusal(scope, receive, send)
            await self._handle(scope, receive, send)

        self._uvicorn = _EmbeddedServer(
            uvicorn.Config(
                handle,
                lifespan="off",
                log_config=None,
                log_level="warning",
                access_log=False,
                # Would let a request pretend to come from another address.
                proxy_headers=False,
                ws="none",
                timeout_graceful_shutdown=1,
            )
        )
        self._sockets: list[socket.socket] = []
        self._port = 0

    def open(self, port: int) -> int:
        """Start listening. Returns the port, which differs if `port` was taken."""
        self._sockets = open_port(port)
        self._port = self._sockets[0].getsockname()[1]
        return self._port

    # Whoever can use the proxy can ask it to connect to this port, and by
    # default that is every device on the network. mitmproxy reports its own
    # connections here before it sends anything on them.

    def proxy_connected(self, sockname: Sequence[Any], peername: Sequence[Any]) -> None:
        """mitmproxy opened a connection on behalf of one of its clients."""
        if peername[1] == self._port:
            self._proxied.add(_address(sockname))

    def proxy_disconnected(self, sockname: Sequence[Any]) -> None:
        self._proxied.discard(_address(sockname))

    async def _handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Answer a request. If close() is called meanwhile, that ends it."""
        has_started = False

        async def send_message(message: Message) -> None:
            nonlocal has_started
            has_started = True
            await send(message)

        request = anyio.CancelScope()
        self._requests.add(request)
        try:
            with request:
                await self._app(scope, receive, send_message)
        finally:
            self._requests.discard(request)
        if request.cancelled_caught:
            # uvicorn expects a complete response.
            if has_started:
                with contextlib.suppress(RuntimeError):
                    await send({"type": "http.response.body", "body": b""})
            else:
                stopping = PlainTextResponse("mitmproxy is stopping\n", status_code=503)
                await stopping(scope, receive, send)

    async def serve(self) -> None:
        """Handle requests until close() is called."""
        try:
            async with self._sessions.run():
                await self._uvicorn.serve(sockets=self._sockets)
        except SystemExit:
            # uvicorn exits when it can't start. That would end mitmproxy too.
            logger.warning("The MCP server could not start")
        except Exception:
            # close() can come before everything has started.
            if not self._uvicorn.should_exit:
                raise

    def close(self) -> None:
        """Free the port and end all connections.

        Not async, because mitmproxy unloads scripts from synchronous code. The
        port has to be free on return: a reloaded script opens it right after.
        """
        # When mitmproxy quits, it leaves no time to finish requests. uvicorn would
        # log an error for each of them.
        logging.getLogger("uvicorn.error").setLevel(logging.CRITICAL)
        self._uvicorn.should_exit = True
        for server in getattr(self._uvicorn, "servers", []):
            server.close()
        for sock in self._sockets:
            if sock.fileno() != -1:
                # In the middle of a start, the loop already watches a socket that
                # is not among the servers yet.
                with contextlib.suppress(NotImplementedError):  # On Windows
                    asyncio.get_running_loop().remove_reader(sock)
                sock.close()
        for request in list(self._requests):
            request.cancel()


async def _answer_probe(server: Server[Any], request: SessionMessage) -> SessionMessage:
    """Answer one request on a connection of its own."""
    to_server, server_reads = anyio.create_memory_object_stream[
        SessionMessage | Exception
    ](1)
    server_writes, from_server = anyio.create_memory_object_stream[SessionMessage](1)
    async with to_server, from_server, anyio.create_task_group() as tasks:
        tasks.start_soon(
            server.run,
            server_reads,
            server_writes,
            server.create_initialization_options(),
        )
        await to_server.send(request)
        answer = await from_server.receive()
        tasks.cancel_scope.cancel()
    return answer


class _StdinLines:
    """The lines of stdin, read by a daemon thread.

    The SDK's own reader can't be cancelled while it waits for a line. That
    leaves mitmdump running after Ctrl+C for as long as stdin stays open.
    """

    def __init__(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._lines: asyncio.Queue[str | None] = asyncio.Queue()
        threading.Thread(target=self._read, name="mcp stdin", daemon=True).start()

    def _read(self) -> None:
        with (
            # The loop is closed if the process is already exiting.
            contextlib.suppress(RuntimeError),
            open(os.dup(0), encoding="utf-8", errors="replace") as stdin,
        ):
            for line in stdin:
                self._loop.call_soon_threadsafe(self._lines.put_nowait, line)
            self._loop.call_soon_threadsafe(self._lines.put_nowait, None)

    def __aiter__(self) -> "_StdinLines":
        return self

    async def __anext__(self) -> str:
        line = await self._lines.get()
        if line is None:
            raise StopAsyncIteration
        return line


class _StdoutWriter:
    """Unbuffered writer on a private copy of fd 1, with fd 1 pointed at stderr.

    The SDK's own stdout wrapper uses a BufferedWriter whose finalizer tries to
    flush leftover bytes after a BrokenPipeError, printing an ignored exception
    to stderr on Python 3.13+.
    """

    def __init__(self) -> None:
        self._fd = os.dup(1)
        try:
            try:
                os.dup2(2, 1)
            except OSError:
                devnull = os.open(os.devnull, os.O_WRONLY)
                try:
                    os.dup2(devnull, 1)
                finally:
                    os.close(devnull)
        except Exception:
            os.close(self._fd)
            raise

    async def write(self, data: str) -> int:
        encoded = data.encode("utf-8")

        def write_all() -> None:
            view = memoryview(encoded)
            while view:
                written = os.write(self._fd, view)
                if written <= 0:
                    raise OSError("short write to stdout")
                view = view[written:]

        await anyio.to_thread.run_sync(write_all)
        return len(data)

    async def flush(self) -> None:
        pass

    def close(self, *, restore: bool) -> None:
        try:
            if restore:
                with contextlib.suppress(OSError):
                    os.dup2(self._fd, 1)
        finally:
            with contextlib.suppress(OSError):
                os.close(self._fd)


async def serve_stdio(server: Server[Any]) -> bool:
    """Serve one MCP client on stdin and stdout, until stdin closes.

    Returns whether there was a client, which is not the case when stdin is
    /dev/null, for example.

    Clients open with a `server/discover` probe. One that gets no answer in
    time (5 seconds in opencode) sends the older `initialize` on the same pipe
    instead. The SDK settles on a protocol at the first request it reads, so
    after a slow start it would read the abandoned probe first and then refuse
    `initialize`. Answering probes separately keeps that choice open until the
    client's first real request.
    """
    had_client = False
    stdin = cast("anyio.AsyncFile[str]", _StdinLines())
    stdout = _StdoutWriter()
    try:
        async with (
            stdio_server(stdin=stdin, stdout=cast("anyio.AsyncFile[str]", stdout)) as (
                client_reads,
                client_writes,
            ),
            anyio.create_task_group() as tasks,
        ):
            logger.info("MCP server running on stdio")
            forward, server_reads = anyio.create_memory_object_stream[
                SessionMessage | Exception
            ](0)

            async def forward_messages() -> None:
                nonlocal had_client
                probing = True
                async with forward:
                    async for message in client_reads:
                        had_client = True
                        if isinstance(message, SessionMessage) and isinstance(
                            message.message, JSONRPCRequest
                        ):
                            if probing and message.message.method == "server/discover":
                                await client_writes.send(
                                    await _answer_probe(server, message)
                                )
                                continue
                            probing = False
                        await forward.send(message)

            tasks.start_soon(forward_messages)
            await server.run(
                server_reads, client_writes, server.create_initialization_options()
            )
            tasks.cancel_scope.cancel()
    except* OSError:
        if not had_client:
            raise
        # The client quit before it got its answer. The pipe is broken then.
    finally:
        # Keep stdout pointed at stderr after a client was seen, or the client
        # gets what mitmproxy still prints as broken messages.
        stdout.close(restore=not had_client)
    return had_client
