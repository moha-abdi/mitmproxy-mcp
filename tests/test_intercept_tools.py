"""Pausing traffic, changing it, and letting clients go again."""

import asyncio
import gzip
from ipaddress import IPv4Address
from typing import Any

import httpx2
import pytest
from mitmproxy import dns
from mitmproxy.test import tflow

from .conftest import StartProxy
from .support import (
    OK,
    Origin,
    Proxy,
    answer,
    read_websocket_frame,
    until,
    websocket_echo,
    websocket_frame,
)


@pytest.mark.parametrize(
    ("expression", "phases"),
    [("~all", ["request", "response"]), ("~q", ["request"]), ("~s", ["response"])],
)
async def test_pause_and_resume(
    proxy: Proxy, origin: Origin, expression: str, phases: list[str]
) -> None:
    result = await proxy.call("set_intercept_filter", filter=expression)
    assert result["status"] == "success"
    client = asyncio.create_task(proxy.fetch(origin.url("/a")))

    for phase in phases:
        (flow,) = await proxy.paused()
        assert flow["paused_at"] == phase
        assert flow["state"] == "paused"
        assert flow["intercepted"] is True
        assert flow["url"] == origin.url("/a")
        assert flow["status_code"] == (200 if phase == "response" else None)
        assert len(origin.received) == (1 if phase == "response" else 0)
        assert not client.done()
        result = await proxy.call("resume_flow", flow_id=flow["id"])
        assert result["paused_at"] == phase

    assert (await client).text == "ok"
    assert (await proxy.call("get_intercepted_flows"))["count"] == 0


async def test_filter_only_pauses_what_matches(proxy: Proxy, origin: Origin) -> None:
    await proxy.call("set_intercept_filter", filter="~u /secret")
    assert (await proxy.fetch(origin.url("/open"))).status_code == 200


@pytest.mark.parametrize(
    ("expression", "problem"),
    [
        ("~nope (", "~nope ("),
        # mitmproxy accepts these, but then they pause nothing, or everything.
        ("~q and ~u login", "The operators are & (and), | (or) and ! (not)"),
        ("(~m GET) OR (~m PUT)", "The operators are"),
        ("~q & not ~u login", "The operators are"),
        ("~q && ~u login", "The operators are"),
        ("~u login|~q", "spaces around & and |"),
        ("login& !~q", "spaces around & and |"),
        ("~s & ~c 5xx", "one whole status code"),
        ("~q & ~h X-Tenant: acme", "spaces or parentheses in quotes"),
        ("POST /login", "use & or | between expressions"),
        ("login ~q", "use & or | between expressions"),
    ],
)
async def test_invalid_filters(proxy: Proxy, expression: str, problem: str) -> None:
    result = await proxy.refused("set_intercept_filter", filter=expression)
    assert problem in result["error"]
    assert (await proxy.call("get_intercepted_flows"))["current_filter"] is None


@pytest.mark.parametrize(
    ("expression", "meaning"),
    [
        ("login", "url matches /login/i"),
        ("~q ~u and", "has no response and url matches /and/i"),
        ("~u a|b & !~s", "url matches /a|b/i and not has response"),
        ("~c 404|~c 500", "response code is 404 or response code is 500"),
        ("!(~b 'x && y')", "not body matches /x && y/is"),
        (
            '~q & (~m POST | ~h "X-Tenant: a")',
            "has no response and (method matches /POST/i or header matches /X-Tenant: a/im)",
        ),
    ],
)
async def test_how_a_filter_was_understood(
    proxy: Proxy, expression: str, meaning: str
) -> None:
    result = await proxy.call("set_intercept_filter", filter=expression)
    assert result["message"] == f"Pauses: {meaning}"
    assert "note" not in result
    status = await proxy.call("get_intercepted_flows")
    assert status["current_filter"] == expression


async def test_question_mark_in_a_filter(proxy: Proxy) -> None:
    """As in a URL that was copied. As a regex it doesn't match that URL."""
    copied = "~q & ~u /items?page=2"
    result = await proxy.call("set_intercept_filter", filter=copied)
    assert "write \\?" in result["note"]
    result = await proxy.call("set_option", key="intercept", value=copied)
    assert "write \\?" in result["note"]
    for right in (r"~q & ~u /items\?page=2", "~u https?://a.com/"):
        result = await proxy.call("set_intercept_filter", filter=right)
        assert "write" not in result["note"]


async def test_filter_of_the_user(proxy: Proxy) -> None:
    proxy.set(intercept="~d example.com")
    result = await proxy.call("set_intercept_filter", filter="~u /a")
    assert result["previous_filter"] == "~d example.com"
    assert "set that again" in result["note"]
    result = await proxy.call("set_intercept_filter", filter="~d example.com")
    assert result["previous_filter"] == "~u /a"
    result = await proxy.call("set_intercept_filter", filter="")
    assert "note" not in result


async def test_clearing_the_filter_reports_who_still_waits(
    proxy: Proxy, origin: Origin
) -> None:
    await proxy.call("set_intercept_filter", filter="~q")
    client = asyncio.create_task(proxy.fetch(origin.url()))
    await proxy.paused()

    result = await proxy.call("set_intercept_filter", filter="")

    assert result["message"] == "Interception disabled"
    assert "1 flows are still paused" in result["note"]
    status = await proxy.call("get_intercepted_flows")
    assert status["current_filter"] is None
    assert status["intercept_active"] is False
    result = await proxy.call("resume_all")
    assert result["resumed_count"] == 1
    assert "note" not in result
    assert (await client).status_code == 200


async def test_resume_all_while_the_filter_is_active(
    proxy: Proxy, origin: Origin
) -> None:
    await proxy.call("set_intercept_filter", filter="~u /a")
    client = asyncio.create_task(proxy.fetch(origin.url("/a")))
    for paused_at in ("request", "response"):
        (flow,) = await proxy.paused()
        assert flow["paused_at"] == paused_at
        result = await proxy.call("resume_all")
        assert ("The filter is still active" in str(result)) == (paused_at == "request")
    assert (await client).status_code == 200


async def test_filter_from_the_config_file(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy() as proxy:
        proxy.set(intercept="~q")
        status = await proxy.call("get_intercepted_flows")
        assert status["current_filter"] == "~q"
        client = asyncio.create_task(proxy.fetch(origin.url()))
        await proxy.paused()

        # The user turns interception off in the UI.
        proxy.set(intercept_active=False)
        assert (await proxy.fetch(origin.url("/other"))).status_code == 200
        assert (await proxy.call("get_status"))["intercept_active"] is False
        await proxy.call("resume_all")
        assert (await client).status_code == 200


async def test_change_a_request(proxy: Proxy, origin: Origin) -> None:
    await proxy.call("set_intercept_filter", filter="~q")
    client = asyncio.create_task(
        proxy.fetch(origin.url("/a"), "POST", content=b"old", headers={"X-A": "1"})
    )
    (flow,) = await proxy.paused()

    result = await proxy.call(
        "resume_flow",
        flow_id=flow["id"],
        method="PUT",
        url=origin.url("/b"),
        headers={"X-B": "2"},
        remove_headers=["X-A", "X-Typo"],
        body="newer",
    )

    assert result["changed"] == ["body", "headers", "method", "remove_headers", "url"]
    assert result["headers_not_found"] == ["X-Typo"]
    assert (await client).status_code == 200
    assert origin.last.line == "PUT /b HTTP/1.1"
    assert origin.last.body == b"newer"
    assert origin.last.header("X-A") == []
    assert origin.last.header("X-B") == ["2"]


async def test_send_a_paused_request_to_another_server(
    proxy: Proxy, origin: Origin
) -> None:
    async with Origin().running() as other:
        await proxy.call("set_intercept_filter", filter="~q")
        client = asyncio.create_task(proxy.fetch(origin.url("/a")))
        (flow,) = await proxy.paused()
        await proxy.call("resume_flow", flow_id=flow["id"], url=other.url("/b"))
        assert (await client).status_code == 200
        assert other.last.path == "/b"
        assert origin.received == []


async def test_change_a_response(proxy: Proxy, origin: Origin) -> None:
    body = gzip.compress(b"old")
    length = f"Length: {len(body)}\r\nContent-Encoding: gzip".encode()
    origin.answers["/"] = OK.removesuffix(b"ok").replace(b"Length: 2", length) + body
    await proxy.call("set_intercept_filter", filter="~s")
    client = asyncio.create_task(proxy.fetch(origin.url()))
    (flow,) = await proxy.paused()

    await proxy.call(
        "resume_flow",
        flow_id=flow["id"],
        status_code=503,
        headers={"X-A": "1", "Set-Cookie": ["a=1", "b=2"]},
        body="changed",
    )

    response = await client
    assert response.status_code == 503
    assert response.reason_phrase == "Service Unavailable"
    assert response.headers["X-A"] == "1"
    assert response.headers.get_list("Set-Cookie") == ["a=1", "b=2"]
    assert response.text == "changed"


async def test_changes_that_make_no_sense_leave_the_flow_paused(
    proxy: Proxy, origin: Origin
) -> None:
    await proxy.call("set_intercept_filter", filter="~all")
    client = asyncio.create_task(proxy.fetch(origin.url()))
    (flow,) = await proxy.paused()
    result = await proxy.refused("resume_flow", flow_id=flow["id"], status_code=500)
    assert "status_code" in result["error"]
    await proxy.refused("resume_flow", flow_id=flow["id"], url="nonsense")
    await proxy.call("resume_flow", flow_id=flow["id"])

    (flow,) = await proxy.paused()
    result = await proxy.refused("resume_flow", flow_id=flow["id"], method="PUT")
    assert "method" in result["error"]
    # Not an answer. The client would wait for the real one.
    await proxy.refused("resume_flow", flow_id=flow["id"], status_code=100)
    await proxy.call("resume_all")
    assert (await client).status_code == 200


async def test_refused_changes_change_nothing(proxy: Proxy, origin: Origin) -> None:
    await proxy.call("set_intercept_filter", filter="~all")
    client = asyncio.create_task(
        proxy.fetch(origin.url("/a"), "POST", content=b"old", headers={"X-A": "1"})
    )
    (flow,) = await proxy.paused()
    refused: list[dict[str, Any]] = [
        {"method": "DELETE", "url": "nonsense"},
        {"url": origin.url("/b"), "headers": {"bad name": "x"}},
        {"remove_headers": ["X-A"], "headers": {"X-B": "a\nb"}},
        {"headers": {"X-B": "1"}, "body": "%", "body_encoding": "base64"},
    ]
    for changes in refused:
        await proxy.refused("resume_flow", flow_id=flow["id"], **changes)
    await proxy.call("resume_flow", flow_id=flow["id"])

    await proxy.paused()
    assert origin.last.line == "POST /a HTTP/1.1"
    assert origin.last.body == b"old"
    assert origin.last.header("X-A") == ["1"]
    assert origin.last.header("X-B") == []
    changes = {"status_code": 404, "headers": {"bad name": "x"}}
    await proxy.refused("resume_flow", flow_id=flow["id"], **changes)
    await proxy.call("resume_flow", flow_id=flow["id"])
    assert (await client).status_code == 200


async def test_streamed_bodies_are_already_sent(
    start_proxy: StartProxy, origin: Origin
) -> None:
    origin.answers["/"] = answer(b"large answer")
    async with start_proxy(stream_large_bodies="5") as proxy:
        await proxy.call("set_intercept_filter", filter="~all")
        for tool in ("resume_flow", "drop_flow"):
            client = asyncio.create_task(
                proxy.fetch(origin.url(), "POST", content=b"large question")
            )
            for phase in ("request", "response"):
                (flow,) = await proxy.paused()
                assert flow["paused_at"] == phase
                result = await proxy.refused(
                    "resume_flow", flow_id=flow["id"], body="changed"
                )
                assert f"Can't change this {phase}" in result["error"]
                assert "still paused" in result["error"]
                if phase == "response":
                    result = await proxy.call(tool, flow_id=flow["id"])
                    assert ("already been sent" in result["message"]) == (
                        tool == "drop_flow"
                    )
                else:
                    await proxy.call("resume_flow", flow_id=flow["id"])
            assert (await client).text == "large answer"
            assert origin.last.body == b"large question"


@pytest.mark.parametrize(
    ("method", "changes"),
    [("GET", {"status_code": 204}), ("GET", {"status_code": 304}), ("HEAD", {})],
)
async def test_responses_that_have_no_body(
    proxy: Proxy, origin: Origin, method: str, changes: dict[str, Any]
) -> None:
    """The client would take one for the start of its next response."""
    await proxy.call("set_intercept_filter", filter="~s & ~u /first")
    if method == "HEAD":
        origin.answers["/first"] = OK.removesuffix(b"ok")
    async with proxy.connect() as (reader, writer):
        head = f"{method} {origin.url('/first')} HTTP/1.1\r\nHost: a.test\r\n\r\n"
        writer.write(head.encode())
        (flow,) = await proxy.paused()
        result = await proxy.refused(
            "resume_flow", flow_id=flow["id"], body="x", **changes
        )
        assert "can't have a body" in result["error"]
        await proxy.call("resume_flow", flow_id=flow["id"], **changes)

        first = await reader.readuntil(b"\r\n\r\n")
        assert first.startswith(b"HTTP/1.1 %d " % changes.get("status_code", 200))
        head = f"GET {origin.url('/second')} HTTP/1.1\r\nHost: a.test\r\n\r\n"
        writer.write(head.encode())
        assert await reader.readexactly(len(OK)) == OK


@pytest.mark.parametrize("expression", ["~q", "~s"])
async def test_clients_that_are_gone(
    proxy: Proxy, origin: Origin, expression: str
) -> None:
    await proxy.call("set_intercept_filter", filter=expression)
    for tool in ("resume_flow", "resume_all"):
        async with proxy.connect() as (_, writer):
            head = f"GET {origin.url()} HTTP/1.1\r\nHost: a.test\r\n\r\n"
            writer.write(head.encode())
            (flow,) = await proxy.paused()
        (paused,) = proxy.addon._storage.paused()
        await until(lambda: not paused.client_conn.connected)

        if tool == "resume_flow":
            result = await proxy.refused(tool, flow_id=flow["id"])
            assert "got no further: Client disconnected" in result["error"]
        else:
            result = await proxy.call(tool)
            assert result["failed"] == {flow["id"]: "Client disconnected."}
    assert len(origin.received) == (2 if expression == "~s" else 0)


@pytest.mark.parametrize("expression", ["~q", "~s"])
async def test_drop(proxy: Proxy, origin: Origin, expression: str) -> None:
    await proxy.call("set_intercept_filter", filter=expression)
    client = asyncio.create_task(proxy.fetch(origin.url()))
    (flow,) = await proxy.paused()

    result = await proxy.call("drop_flow", flow_id=flow["id"])

    assert result["message"] == "Flow dropped/killed"
    # The client is told, and doesn't wait for its timeout.
    with pytest.raises(httpx2.RemoteProtocolError):
        await client
    assert len(origin.received) == (1 if expression == "~s" else 0)
    (flow,) = await proxy.flows()
    assert flow["state"] == "failed"
    assert (await proxy.call("get_intercepted_flows"))["count"] == 0


@pytest.mark.parametrize("tool", ["resume_flow", "drop_flow"])
async def test_flows_that_are_not_paused(
    proxy: Proxy, origin: Origin, tool: str
) -> None:
    flow_id = await proxy.capture(origin.url())
    result = await proxy.refused(tool, flow_id=flow_id)
    assert result["error"] == f"Flow is not intercepted: {flow_id}"
    result = await proxy.refused(tool, flow_id="nope")
    assert "Flow not found: nope" in result["error"]


async def test_paused_flows_survive_clearing_and_limits(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(mcp_max_flows=2) as proxy:
        await proxy.call("set_intercept_filter", filter="~q & ~u /paused")
        client = asyncio.create_task(proxy.fetch(origin.url("/paused")))
        (paused,) = await proxy.paused()
        for _ in range(4):
            await proxy.fetch(origin.url())

        result = await proxy.call("clear_flows")

        assert result["kept"] == {"paused": 1}
        assert "waiting" in result["note"]
        assert [f["id"] for f in await proxy.flows()] == [paused["id"]]
        (flow,) = await proxy.paused()
        assert flow["id"] == paused["id"]
        await proxy.call("resume_flow", flow_id=paused["id"])
        assert (await client).status_code == 200


async def test_flows_that_only_look_paused(proxy: Proxy, origin: Origin) -> None:
    """They were saved, or edited, while they were paused."""
    saved = tflow.tflow(resp=True)
    saved.intercepted, saved.live = True, False
    await proxy.load(saved)

    await proxy.call("set_intercept_filter", filter="~s")
    client = asyncio.create_task(proxy.fetch(origin.url()))
    (flow,) = await proxy.paused()
    await proxy.call("resume_flow", flow_id=flow["id"], body="changed")
    await client
    reverted = proxy.addon._storage.get(flow["id"])
    assert reverted is not None
    reverted.revert()

    assert (await proxy.call("get_intercepted_flows"))["count"] == 0
    assert {f["state"] for f in await proxy.flows()} == {"complete"}
    await proxy.refused("resume_flow", flow_id=saved.id)
    assert (await proxy.call("clear_flows"))["cleared"] == 2


# --- Other kinds of traffic --------------------------------------------------

_ADDRESS = IPv4Address("192.0.2.1")


async def test_websocket_messages(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = websocket_echo
    async with proxy.websocket(origin.url()) as (reader, writer):
        await proxy.call("set_intercept_filter", filter="~websocket & ~b pay")

        writer.write(websocket_frame(b"pay $1", masked=True))
        (flow,) = await proxy.paused()
        assert flow["paused_at"] == "message"
        result = await proxy.refused("resume_flow", flow_id=flow["id"], method="PUT")
        assert "method" in result["error"]
        await proxy.call("resume_flow", flow_id=flow["id"], body="get $2")
        assert await read_websocket_frame(reader) == b"get $2"

        writer.write(websocket_frame(b"pay $3", masked=True))
        (flow,) = await proxy.paused()
        result = await proxy.call("drop_flow", flow_id=flow["id"])
        assert "connection stays open" in result["message"]

        # Filters look at the whole connection, so this one matches from now on.
        writer.write(websocket_frame(b"hello", masked=True))
        await proxy.paused()
        await proxy.call("set_intercept_filter", filter="")
        await proxy.call("resume_all")
        assert await read_websocket_frame(reader) == b"hello"

    messages = await proxy.call("get_flow_messages", flow_id=flow["id"])
    assert [(m["from"], m["text"]) for m in messages["messages"]] == [
        ("client", "get $2"),
        ("server", "get $2"),
        ("client", "pay $3"),
        ("client", "hello"),
        ("server", "hello"),
    ]
    assert messages["messages"][2]["dropped"] is True


async def test_long_websocket_messages(proxy: Proxy, origin: Origin) -> None:
    """mitmproxy cuts changed messages every 4000 bytes, also within characters."""
    origin.answers["/"] = websocket_echo
    async with proxy.websocket(origin.url()) as (reader, writer):
        await proxy.call("set_intercept_filter", filter="~websocket")
        writer.write(websocket_frame(b"short", masked=True))
        (flow,) = await proxy.paused()
        await proxy.call("set_intercept_filter", filter="")
        await proxy.call("resume_flow", flow_id=flow["id"], body="日本" * 2000)
        assert (await read_websocket_frame(reader)).decode() == "日本" * 2000


async def test_websocket_message_that_nobody_receives(
    proxy: Proxy, origin: Origin
) -> None:
    origin.answers["/"] = websocket_echo
    async with proxy.websocket(origin.url()) as (_, writer):
        await proxy.call("set_intercept_filter", filter="~bs hello")
        writer.write(websocket_frame(b"hello", masked=True))
        (flow,) = await proxy.paused()
    (paused,) = proxy.addon._storage.paused()
    await until(lambda: not paused.client_conn.connected)
    result = await proxy.refused("resume_flow", flow_id=flow["id"])
    assert "closed the connection" in result["error"]


async def test_redaction_placeholders_in_messages(
    start_proxy: StartProxy, origin: Origin
) -> None:
    origin.answers["/"] = websocket_echo
    async with (
        start_proxy(mcp_redact=True) as proxy,
        proxy.websocket(origin.url()) as (reader, writer),
    ):
        await proxy.call("set_intercept_filter", filter="~websocket")
        message = b'{"password": "hunter22"}'
        writer.write(websocket_frame(message, masked=True))
        (flow,) = await proxy.paused()
        await proxy.call("set_intercept_filter", filter="")
        shown = await proxy.call("get_flow_messages", flow_id=flow["id"])
        text = shown["messages"][0]["text"]
        assert text == '{"password": "[REDACTED]"}'

        result = await proxy.refused("resume_flow", flow_id=flow["id"], body=text)
        assert "[REDACTED]" in result["error"]
        await proxy.call("resume_flow", flow_id=flow["id"])
        assert await read_websocket_frame(reader) == message


async def test_tcp_messages(start_proxy: StartProxy) -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while data := await reader.read(100):
            writer.write(data)
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with (
        server,
        start_proxy(mode=f"reverse:tcp://127.0.0.1:{port}") as proxy,
        proxy.connect() as (reader, writer),
    ):
        await proxy.call("set_intercept_filter", filter="~b secret")
        writer.write(b"secret 1")
        (flow,) = await proxy.paused()
        assert (flow["type"], flow["paused_at"]) == ("tcp", "message")
        await proxy.call("resume_flow", flow_id=flow["id"], body="public")
        assert await reader.read(100) == b"public"

        writer.write(b"secret 2")
        (flow,) = await proxy.paused()
        await proxy.call("drop_flow", flow_id=flow["id"])
        await proxy.call("set_intercept_filter", filter="")
        writer.write(b"open")
        assert await reader.read(100) == b"open"


class _Datagrams(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.received: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, address: Any) -> None:
        self.received.put_nowait(data)


async def test_udp_messages(start_proxy: StartProxy) -> None:
    loop = asyncio.get_running_loop()
    transport, server = await loop.create_datagram_endpoint(
        _Datagrams, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    async with start_proxy(mode=f"reverse:udp://127.0.0.1:{port}") as proxy:
        host, proxy_port = proxy.address.removeprefix("http://").split(":")
        client, _ = await loop.create_datagram_endpoint(
            _Datagrams, remote_addr=(host, int(proxy_port))
        )
        await proxy.call("set_intercept_filter", filter="~all")
        client.sendto(b"one")
        (flow,) = await proxy.paused()
        assert (flow["type"], flow["paused_at"]) == ("udp", "message")
        await proxy.call("resume_flow", flow_id=flow["id"], body="changed")
        async with asyncio.timeout(20):
            assert await server.received.get() == b"changed"

        client.sendto(b"two")
        (flow,) = await proxy.paused()
        result = await proxy.call("drop_flow", flow_id=flow["id"])
        assert "empty packet" in result["message"]
        async with asyncio.timeout(20):
            assert await server.received.get() == b""
        client.close()
    transport.close()


class _DnsServer(asyncio.DatagramProtocol):
    """Says that every name is at 192.0.2.1."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, address: Any) -> None:
        query = dns.DNSMessage.unpack(data)
        self.asked.append(query.questions[0].name)
        name = query.questions[0].name
        answer = query.succeed([dns.ResourceRecord.A(name, _ADDRESS)])
        self.transport.sendto(answer.packed, address)


class _DnsClient(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.answers: asyncio.Queue[dns.DNSMessage] = asyncio.Queue()

    def datagram_received(self, data: bytes, address: Any) -> None:
        self.answers.put_nowait(dns.DNSMessage.unpack(data))


async def test_dns_queries(start_proxy: StartProxy) -> None:
    loop = asyncio.get_running_loop()
    transport, server = await loop.create_datagram_endpoint(
        _DnsServer, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    async with start_proxy(mode=f"reverse:dns://127.0.0.1:{port}") as proxy:
        host, proxy_port = proxy.address.removeprefix("http://").split(":")
        sender, client = await loop.create_datagram_endpoint(
            _DnsClient, remote_addr=(host, int(proxy_port))
        )

        def ask(name: str, id: int) -> None:
            question = dns.Question(name, dns.types.A, dns.classes.IN)
            query = dns.DNSMessage(
                id=id,
                query=True,
                op_code=dns.op_codes.QUERY,
                authoritative_answer=False,
                truncation=False,
                recursion_desired=True,
                recursion_available=False,
                reserved=0,
                response_code=dns.response_codes.NOERROR,
                questions=[question],
                answers=[],
                authorities=[],
                additionals=[],
                timestamp=0,
            )
            sender.sendto(query.packed)

        await proxy.call("set_intercept_filter", filter="~q")
        ask("one.test", 1)
        (flow,) = await proxy.paused()
        assert (flow["type"], flow["paused_at"]) == ("dns", "request")
        assert flow["query"][0]["name"] == "one.test"
        await proxy.refused("resume_flow", flow_id=flow["id"], body="x")
        await proxy.call("resume_flow", flow_id=flow["id"])
        async with asyncio.timeout(20):
            answer = await client.answers.get()
        assert answer.answers[0].ipv4_address == _ADDRESS

        ask("two.test", 2)
        (flow,) = await proxy.paused()
        await proxy.call("drop_flow", flow_id=flow["id"])
        async with asyncio.timeout(20):
            answer = await client.answers.get()
        assert answer.response_code == dns.response_codes.SERVFAIL
        assert server.asked == ["one.test"]

        ask("two.test", 2)  # mitmproxy uses the dropped flow for this again.
        (flow,) = await proxy.paused()
        await proxy.call("resume_all")
        sender.close()
    transport.close()
