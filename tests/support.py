"""A real mitmproxy and a real web server for tests to use."""

import asyncio
import contextlib
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

import httpx2
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived, StreamEnded
from mcp import Client
from mitmproxy import options
from mitmproxy.flow import Flow
from mitmproxy.tools.dump import DumpMaster
from mitmproxy.tools.web.master import WebMaster

import mitmproxy_mcp
from mitmproxy_mcp.addon import MCPAddon
from mitmproxy_mcp.registry import Instance, read_all

SCRIPT = Path(mitmproxy_mcp.__file__).parent / "script" / "addon.py"

OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return int(s.getsockname()[1])


async def until(condition: Callable[[], Any]) -> Any:
    """Wait until `condition` returns something true, and return that."""
    async with asyncio.timeout(60):
        while not (result := condition()):
            await asyncio.sleep(0.005)
    return result


class Received(NamedTuple):
    """A request as it arrived."""

    head: bytes
    body: bytes

    @property
    def line(self) -> str:
        return self.head.split(b"\r\n")[0].decode("latin-1")

    @property
    def path(self) -> str:
        return self.line.split(" ")[1]

    def header(self, name: str) -> list[str]:
        """All values of a header."""
        found = re.findall(rb"(?im)^%s: ?(.*?)\r$" % name.encode(), self.head)
        return [value.decode("latin-1") for value in found]


class Exchange(NamedTuple):
    """A request that waits for its answer."""

    request: Received
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter


Answer = bytes | Callable[[Exchange], Awaitable[None]]


def answer(body: bytes, *headers: str, status: int = 200) -> bytes:
    """A response with this body and these headers, written as "Name: value"."""
    lines = [f"HTTP/1.1 {status} Test", f"Content-Length: {len(body)}", *headers]
    return "".join(f"{line}\r\n" for line in lines).encode("latin-1") + b"\r\n" + body


async def never(_: Exchange) -> None:
    """Answer nothing."""
    await asyncio.Event().wait()


async def slow(exchange: Exchange) -> None:
    """Headers now, body later."""
    head, blank_line, body = OK.partition(b"\r\n\r\n")
    exchange.writer.write(head + blank_line)
    await asyncio.sleep(0.2)
    exchange.writer.write(body)


async def websocket_echo(exchange: Exchange) -> None:
    """Accept a WebSocket and send back all messages."""
    exchange.writer.write(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\n\r\n"
    )
    while True:
        exchange.writer.write(
            websocket_frame(await read_websocket_frame(exchange.reader))
        )


def websocket_frame(text: bytes, masked: bool = False) -> bytes:
    """A text message. Those from clients have to be masked."""
    size = len(text)
    length = bytes([size]) if size < 126 else bytes([126]) + size.to_bytes(2)
    if masked:
        return bytes([0x81, 0x80 | length[0], *length[1:], 0, 0, 0, 0]) + text
    return b"\x81" + length + text


async def read_websocket_frame(reader: asyncio.StreamReader) -> bytes:
    _, second = await reader.readexactly(2)
    length = second & 0x7F
    if length == 126:
        length = int.from_bytes(await reader.readexactly(2))
    mask = await reader.readexactly(4) if second & 0x80 else b"\0\0\0\0"
    data = await reader.readexactly(length)
    return bytes(byte ^ mask[i % 4] for i, byte in enumerate(data))


class Origin:
    """A web server that records requests byte by byte.

    It answers with what `answers` has for the path, and otherwise with "ok".
    """

    def __init__(self) -> None:
        self.received: list[Received] = []
        self.answers: dict[str, Answer] = {}
        self.port = 0
        self._tasks: set[asyncio.Task[None]] = set()

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    @property
    def last(self) -> Received:
        return self.received[-1]

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator["Origin"]:
        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            task = asyncio.ensure_future(self._serve(reader, writer))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

        server = await asyncio.start_server(accept, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            server.close()
            for task in list(self._tasks):
                task.cancel()

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        with contextlib.suppress(
            asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError
        ):
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                request = Received(head, b"")
                if length := request.header("content-length"):
                    body = await reader.readexactly(int(length[0]))
                elif "chunked" in "".join(request.header("transfer-encoding")):
                    body = b""
                    while size := int(await reader.readline(), 16):
                        body += (await reader.readexactly(size + 2))[:-2]
                    await reader.readline()
                else:
                    body = b""
                request = Received(head, body)
                self.received.append(request)
                reply = self.answers.get(request.path.partition("?")[0], OK)
                if isinstance(reply, bytes):
                    writer.write(reply)
                    if b"content-length" not in reply.lower():
                        break
                else:
                    await reply(Exchange(request, reader, writer))
                    if writer.is_closing():
                        break
        writer.close()


class Proxy:
    """A running mitmproxy with the addon, and its tools."""

    def __init__(self, master: DumpMaster | WebMaster, addon: MCPAddon) -> None:
        self.master = master
        self.addon = addon

    @property
    def is_mitmdump(self) -> bool:
        return isinstance(self.master, DumpMaster)

    @property
    def address(self) -> str:
        host, port = self.master.addons.get("proxyserver").listen_addrs()[0][:2]
        return f"http://{host}:{port}"

    @property
    def mcp(self) -> str:
        """Where its MCP server is."""
        assert self.addon._instance is not None
        return f"http://127.0.0.1:{self.addon._instance.port}"

    def set(self, **options: Any) -> None:
        self.master.options.update(**options)

    async def fetch(
        self, url: str, method: str = "GET", **options: Any
    ) -> httpx2.Response:
        """Send a request through the proxy, as an app would."""
        async with httpx2.AsyncClient(
            proxy=self.address, trust_env=False, timeout=30
        ) as client:
            return await client.request(method, url, **options)

    async def capture(self, url: str, method: str = "GET", **options: Any) -> str:
        """Like fetch(). Returns the ID of the flow."""
        known = {flow["id"] for flow in await self.flows()}
        await self.fetch(url, method, **options)
        (new,) = [f["id"] for f in await self.flows() if f["id"] not in known]
        return str(new)

    @contextlib.asynccontextmanager
    async def connect(
        self,
    ) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
        """A plain connection to the proxy, for what httpx can't do."""
        host, port = self.address.removeprefix("http://").split(":")
        reader, writer = await asyncio.open_connection(host, int(port))
        try:
            yield reader, writer
        finally:
            writer.close()

    @contextlib.asynccontextmanager
    async def websocket(
        self, url: str
    ) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
        async with self.connect() as (reader, writer):
            writer.write(
                f"GET {url} HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".encode()
            )
            assert b" 101 " in await reader.readuntil(b"\r\n\r\n")
            yield reader, writer

    async def load(self, *flows: Flow) -> None:
        """Add flows as if they were read from a file."""
        for flow in flows:
            await self.master.load_flow(flow)

    async def paused(self, count: int = 1) -> list[dict[str, Any]]:
        """Wait until some flows are paused, and return them."""
        await until(lambda: len(self.addon._storage.paused()) == count)
        result = await self.call("get_intercepted_flows")
        flows: list[dict[str, Any]] = result["flows"]
        return flows

    async def flows(self, **arguments: Any) -> list[dict[str, Any]]:
        result = await self.call("get_flows", **arguments)
        flows: list[dict[str, Any]] = result["flows"]
        return flows

    async def raw_call(self, tool: str, **arguments: Any) -> tuple[str, bool]:
        """What a client gets: the text of the result, and whether it is an error."""
        async with Client(self.addon._server) as client:
            result = await client.call_tool(tool, arguments)
        (content,) = result.content
        assert content.type == "text"
        return content.text, bool(result.is_error)

    async def call(self, tool: str, **arguments: Any) -> dict[str, Any]:
        text, is_error = await self.raw_call(tool, **arguments)
        assert not is_error, text
        result: dict[str, Any] = json.loads(text)
        return result

    async def refused(self, tool: str, **arguments: Any) -> dict[str, Any]:
        """Call a tool that has to report an error."""
        text, is_error = await self.raw_call(tool, **arguments)
        assert is_error, text
        result: dict[str, Any] = json.loads(text)
        return result


@contextlib.asynccontextmanager
async def running_proxy(
    program: str, confdir: str, mode: str = "regular", **settings: Any
) -> AsyncIterator[Proxy]:
    opts = options.Options(
        confdir=confdir, listen_host="127.0.0.1", listen_port=0, mode=[mode]
    )
    master: DumpMaster | WebMaster
    if program == "mitmweb":
        master = WebMaster(opts, with_termlog=False)
        opts.update(web_port=free_port(), web_open_browser=False)
    else:
        master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    addon = MCPAddon()
    master.addons.add(addon)
    opts.update(**{"mcp_port": 0, **settings})

    running = asyncio.create_task(master.run())
    try:
        await until(lambda: addon._running or running.done())
        yield Proxy(master, addon)
    finally:
        master.shutdown()
        await running


class Mitmdump:
    """A mitmdump process that loads the addon like a user would."""

    def __init__(self, confdir: str, log: Path) -> None:
        self._confdir = confdir
        self._log = log
        self.process: subprocess.Popen[bytes] | None = None

    def start(
        self,
        script: Path = SCRIPT,
        cwd: Path | None = None,
        stdin: int = subprocess.DEVNULL,
        stdout: int | None = None,
        **options: str | int,
    ) -> subprocess.Popen[bytes]:
        """Its output goes to `log`, except what `stdout` takes."""
        command = [str(Path(sys.executable).with_name("mitmdump")), "-s", str(script)]
        settings = {"confdir": self._confdir, "listen_host": "127.0.0.1"}
        settings |= {"listen_port": "0", "mcp_port": "0"}
        for name, value in (settings | options).items():
            command += ["--set", f"{name}={value}"]
        environment = dict(os.environ)
        if stdout is None:
            environment["PYTHONUNBUFFERED"] = "1"
        with self._log.open("wb") as log:
            self.process = subprocess.Popen(
                command,
                cwd=cwd,
                env=environment,
                stdin=stdin,
                stdout=stdout or log,
                stderr=log,
            )
        return self.process

    @property
    def log(self) -> str:
        return self._log.read_text()

    async def instance(self) -> Instance:
        """What it recorded about itself, as soon as that is there."""
        process = self.process
        assert process is not None

        def find() -> Instance | None:
            assert process.poll() is None, self.log
            return next((i for i in read_all() if i.pid == process.pid), None)

        instance: Instance = await until(find)
        return instance

    async def stop(self) -> int:
        """Quit as with Ctrl+C. Returns the exit code."""
        assert self.process is not None
        self.process.send_signal(signal.SIGINT)
        return await asyncio.to_thread(self.process.wait, 60)

    def kill(self) -> None:
        if self.process is not None:
            self.process.kill()
            self.process.wait()


class SecureOrigin:
    """An HTTPS server that speaks HTTP/2 if the client offers it.

    Records the headers of requests, and which server name and protocols the TLS
    handshake asked for. Its certificate is for example.test.
    """

    def __init__(self, certificate: Path) -> None:
        self.certificate = certificate
        self.received: list[list[tuple[str, str]]] = []
        self.server_names: list[str | None] = []
        self.port = 0

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator["SecureOrigin"]:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.certificate)
        context.set_alpn_protocols(["h2", "http/1.1"])
        context.sni_callback = lambda _socket, name, _ctx: self.server_names.append(
            name
        )
        server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=context)
        self.port = server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            server.close()

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError):
            if writer.get_extra_info("ssl_object").selected_alpn_protocol() == "h2":
                await self._serve_http2(reader, writer)
            else:
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
                lines = head.splitlines()[1:-1]
                self.received.append([tuple(s.split(": ", 1)) for s in lines])  # type: ignore[misc]
                writer.write(OK)
                await writer.drain()
        writer.close()

    async def _serve_http2(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        connection = H2Connection(
            H2Configuration(client_side=False, header_encoding="latin-1")
        )
        connection.initiate_connection()
        writer.write(connection.data_to_send())
        while data := await reader.read(65536):
            for event in connection.receive_data(data):
                if isinstance(event, RequestReceived):
                    self.received.append([(str(n), str(v)) for n, v in event.headers])
                elif isinstance(event, StreamEnded):
                    head = [(":status", "200"), ("content-type", "text/plain")]
                    connection.send_headers(event.stream_id, head)
                    connection.send_data(event.stream_id, b"ok", end_stream=True)
            writer.write(connection.data_to_send())
            await writer.drain()


def create_certificate(path: Path) -> Path:
    """A self-signed certificate for example.test, with its key."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("example.test")]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(
        certificate.public_bytes(Encoding.PEM)
        + key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return path
