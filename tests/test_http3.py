"""Requests that were captured over HTTP/3 are sent over HTTP/3 again."""

import asyncio
import ssl
from pathlib import Path
from typing import Any

from aioquic.asyncio import connect, serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

from .conftest import StartProxy
from .support import create_certificate


class _Peer(QuicConnectionProtocol):
    """Either side of a connection. Collects the only message that it gets."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.headers: dict[str, str] = {}
        self.body = b""
        self.complete = asyncio.Event()

    def quic_event_received(self, event: Any) -> None:
        for part in self.http.handle_event(event):
            if isinstance(part, HeadersReceived):
                self.headers = {k.decode(): v.decode() for k, v in part.headers}
            elif isinstance(part, DataReceived):
                self.body += part.data
            if part.stream_ended:  # type: ignore[attr-defined]
                self.complete.set()
                self.ended(part.stream_id)  # type: ignore[attr-defined]

    def ended(self, stream: int) -> None:
        pass


async def test_replay(start_proxy: StartProxy, tmp_path: Path) -> None:
    received: list[_Peer] = []

    class Server(_Peer):
        def ended(self, stream: int) -> None:
            received.append(self)
            self.http.send_headers(stream, [(b":status", b"200")])
            self.http.send_data(stream, b"ok", end_stream=True)
            self.transmit()

    certificate = create_certificate(tmp_path / "origin.pem")
    configuration = QuicConfiguration(alpn_protocols=["h3"], is_client=False)
    configuration.load_cert_chain(certificate)
    server = await serve(
        "127.0.0.1", 0, configuration=configuration, create_protocol=Server
    )
    port = server._transport.get_extra_info("sockname")[1]  # type: ignore[union-attr]

    mode = f"reverse:http3://127.0.0.1:{port}"
    async with start_proxy(mode=mode, ssl_insecure=True) as proxy:
        app = QuicConfiguration(alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE)
        proxy_port = int(proxy.address.rpartition(":")[2])
        async with (
            asyncio.timeout(30),
            connect(
                "127.0.0.1", proxy_port, configuration=app, create_protocol=_Peer
            ) as client,
        ):
            assert isinstance(client, _Peer)
            request = {
                ":method": "GET",
                ":scheme": "https",
                ":authority": "example.test",
                ":path": "/one",
            }
            stream = client._quic.get_next_available_stream_id()
            fields = [(k.encode(), v.encode()) for k, v in request.items()]
            client.http.send_headers(stream, fields, end_stream=True)
            client.transmit()
            await client.complete.wait()
        (flow,) = await proxy.flows()

        result = await proxy.call("replay_request", flow_id=flow["id"], timeout=5)
        assert result["response"]["http_version"] == "HTTP/3"
        assert received[-1].headers[":path"] == "/one"

        changes = {"url": flow["url"].replace("one", "two"), "method": "POST"}
        result = await proxy.call(
            "modify_and_send", flow_id=flow["id"], body="question", **changes
        )
        assert result["response"]["http_version"] == "HTTP/3"
        assert result["response"]["body"] == "ok"
        assert received[-1].headers[":path"] == "/two"
        assert received[-1].body == b"question"
        assert len(received) == 3
    server.close()
