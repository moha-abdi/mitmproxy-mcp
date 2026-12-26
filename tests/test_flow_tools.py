"""What the tools say about captured traffic."""

import asyncio
import base64
import gzip
import time
from datetime import UTC, datetime
from typing import Any

import httpx2
import pytest
from mitmproxy import exceptions, http
from mitmproxy.net import encoding
from mitmproxy.test import tflow, tutils
from wsproto.frame_protocol import Opcode

from mitmproxy_mcp.serialize import format_time

from .conftest import StartProxy
from .support import (
    OK,
    Exchange,
    Origin,
    Proxy,
    answer,
    never,
    read_websocket_frame,
    slow,
    until,
    websocket_echo,
    websocket_frame,
)


def paths(flows: list[dict[str, Any]]) -> str:
    """The last letter of each URL."""
    return "".join(flow["url"][-1] for flow in flows)


# --- Lists -------------------------------------------------------------------


async def test_list_flows(proxy: Proxy, origin: Origin) -> None:
    for path in ("/a", "/b", "/c"):
        await proxy.fetch(origin.url(path))

    result = await proxy.call("get_flows", limit=2)
    assert paths(result["flows"]) == "cb"
    assert (result["total"], result["count"], result["offset"]) == (3, 2, 0)
    result = await proxy.call("get_flows", limit=2, offset=2)
    assert paths(result["flows"]) == "a"
    assert (result["total"], result["count"], result["offset"]) == (3, 1, 2)


async def test_summary_of_a_flow(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/slow"] = slow
    flow_id = await proxy.capture(origin.url("/slow"), "POST", content=b"x")
    (flow,) = await proxy.flows()

    started = datetime.fromisoformat(flow.pop("timestamp"))
    assert abs((datetime.now(UTC) - started).total_seconds()) < 5
    # The server waits 0.2 seconds before it sends the body.
    assert 200 <= flow.pop("duration_ms") < 1000
    assert flow == {
        "id": flow_id,
        "type": "http",
        "method": "POST",
        "url": origin.url("/slow"),
        "status_code": 200,
        "content_type": "text/plain",
        "response_size": 2,
        "state": "complete",
    }


def test_times_are_local(monkeypatch: pytest.MonkeyPatch) -> None:
    """The user sees them like that, too."""
    if not hasattr(time, "tzset"):
        pytest.skip("not on Windows")
    with monkeypatch.context() as patch:
        patch.setenv("TZ", "EAT-3")
        time.tzset()
        shown = format_time(1.5)
    time.tzset()
    assert shown == "1970-01-01T03:00:01.500+03:00"


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        ({}, "cba"),
        ({"method": "post"}, "b"),
        ({"status_code": 404}, "c"),
        ({"url_pattern": "/A$"}, "a"),
        ({"url_pattern": "^http://127.*/[bc]"}, "cb"),
        ({"url_pattern": "/[ac]", "status_code": 200}, "a"),
        ({"url_pattern": "nothing"}, ""),
        ({"type": "all", "method": "GET"}, "ca"),
    ],
)
async def test_filter_the_list(
    proxy: Proxy, origin: Origin, filters: dict[str, Any], expected: str
) -> None:
    origin.answers["/c"] = answer(b"", status=404)
    await proxy.fetch(origin.url("/a"))
    await proxy.fetch(origin.url("/b"), "POST")
    await proxy.fetch(origin.url("/c"))
    result = await proxy.call("get_flows", **filters)
    assert paths(result["flows"]) == expected
    assert result["total"] == len(expected)


@pytest.mark.parametrize(
    ("tool", "arguments", "problem"),
    [
        ("get_flows", {"limit": 0}, "limit: 0 is less than the minimum of 1"),
        ("get_flows", {"limit": 501}, "limit: 501 is greater than the maximum of 500"),
        ("get_flows", {"offset": -1}, "offset: -1 is less than the minimum of 0"),
        ("get_flows", {"type": "smtp"}, "type: 'smtp' is not one of"),
        ("get_flows", {"host": "x"}, "'host' was unexpected"),
        ("get_flows", {"url_pattern": "("}, "Invalid regex '('"),
        ("search_flows", {"pattern": "("}, "Invalid regex '('"),
        ("search_flows", {"pattern": ""}, "pattern: '' should be non-empty"),
        ("search_flows", {}, "'pattern' is a required property"),
        ("get_flow_by_id", {"flow_id": "nope"}, "Flow not found: nope"),
        ("get_flow_request", {"flow_id": "nope"}, "Flow not found: nope"),
        ("mark_flow", {"flow_id": "nope"}, "Flow not found: nope"),
        ("export_flows", {"flow_ids": ["nope"]}, "Flow not found: nope"),
        ("get_flow_by_id", {"flow_id": None}, "flow_id: None is not of type 'string'"),
        ("export_flows", {"flow_ids": []}, "flow_ids: [] should be non-empty"),
        ("no_such_tool", {}, "Unknown tool: no_such_tool"),
    ],
)
async def test_mistakes_are_explained(
    proxy: Proxy, tool: str, arguments: dict[str, Any], problem: str
) -> None:
    assert problem in (await proxy.refused(tool, **arguments))["error"]


async def test_long_mistakes(proxy: Proxy, origin: Origin) -> None:
    """The end of the error says what is wrong."""
    body = {"items": ["x" * 100] * 100}
    result = await proxy.refused("send_request", url=origin.url(), body=body)
    assert len(result["error"]) < 1100
    assert result["error"].endswith("is not of type 'string'")


async def test_null_is_no_argument(proxy: Proxy, origin: Origin) -> None:
    await proxy.fetch(origin.url("/a"))
    result = await proxy.call("get_flows", method=None, limit=None, url_pattern="a")
    assert result["count"] == 1


async def test_long_links_are_cut_in_lists(proxy: Proxy, origin: Origin) -> None:
    url = origin.url("/a?b=" + "c" * 1000)
    flow_id = await proxy.capture(url)
    (flow,) = await proxy.flows()
    rest = len(url) - 500
    assert flow["url"] == f"{url[:500]} ... ({rest} more characters)"
    assert (await proxy.call("get_flow_request", flow_id=flow_id))["url"] == url


async def test_other_types_of_flows(proxy: Proxy) -> None:
    tcp, udp = tflow.ttcpflow(), tflow.tudpflow()
    dns, failed_dns = tflow.tdnsflow(resp=True), tflow.tdnsflow(err=True)
    await proxy.load(tcp, udp, dns, failed_dns, tflow.tflow(resp=True))

    result = await proxy.call("get_flows")
    assert [flow["type"] for flow in result["flows"]] == ["http"]
    assert result["flows_of_other_types"] == {"dns": 2, "udp": 1, "tcp": 1}

    count = await proxy.call("get_flow_count")
    assert count["count"] == 5
    assert count["by_type"] == {"dns": 2, "udp": 1, "tcp": 1, "http": 1}

    assert len(await proxy.flows(type="all")) == 5
    (flow,) = await proxy.flows(type="tcp")
    assert flow["server_address"] == "192.168.0.1:22"
    assert flow["message_count"] == 2
    result = await proxy.call("get_flow_messages", flow_id=tcp.id)
    assert [m["text"] for m in result["messages"]] == ["hello", "it's me"]
    assert [m["from"] for m in result["messages"]] == ["client", "server"]

    failed, answered = await proxy.flows(type="dns")
    assert answered["query"][0]["name"] == "dns.google"
    assert answered["answers"] == ["8.8.8.8", "8.8.4.4"]
    assert answered["state"] == "complete"
    assert failed["state"] == "failed"
    details = await proxy.call("get_flow_by_id", flow_id=dns.id)
    assert details["response"]["answers"][0]["data"] == "8.8.8.8"

    for tool in ("get_flow_request", "get_flow_response"):
        error = await proxy.refused(tool, flow_id=udp.id)
        assert error["error"] == f"Not an HTTP flow but UDP: {udp.id}"
    error = await proxy.refused("get_flow_messages", flow_id=dns.id)
    assert "Not a WebSocket, TCP or UDP flow" in error["error"]


# --- Details -----------------------------------------------------------------


async def test_details_of_a_flow(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = answer(
        b'{"a": 1}',
        "Content-Type: application/json",
        "Set-Cookie: a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        "Set-Cookie: b=2",
        status=201,
    )
    flow_id = await proxy.capture(
        origin.url("/?q=1"), "POST", content=b"question", headers={"X-A": "1"}
    )
    flow = await proxy.call("get_flow_by_id", flow_id=flow_id)

    request, response = flow["request"], flow["response"]
    assert request["method"] == "POST"
    assert request["url"] == origin.url("/?q=1")
    assert request["http_version"] == "HTTP/1.1"
    assert request["headers"]["X-A"] == "1"
    assert (request["body"], request["body_size"]) == ("question", 8)
    assert (response["status_code"], response["reason"]) == (201, "Test")
    assert (response["body"], response["body_size"]) == ('{"a": 1}', 8)
    assert response["headers"]["Set-Cookie"] == [
        "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        "b=2",
    ]
    assert flow["state"] == "complete"
    assert flow["error"] is None
    assert flow["server_address"] == f"127.0.0.1:{origin.port}"
    assert flow["timestamp_start"] <= request["timestamp"] <= response["timestamp"]
    assert response["timestamp"] <= flow["timestamp_end"]

    assert await proxy.call("get_flow_request", flow_id=flow_id) == request
    assert await proxy.call("get_flow_response", flow_id=flow_id) == response


async def test_http2_cookies_and_trailers(proxy: Proxy) -> None:
    flow = tflow.tflow(
        req=tutils.treq(
            http_version=b"HTTP/2.0",
            headers=http.Headers([(b"cookie", b"a=1"), (b"cookie", b"b=2")]),
        ),
        resp=tutils.tresp(trailers=http.Headers([(b"grpc-status", b"7")])),
    )
    await proxy.load(flow)
    result = await proxy.call("get_flow_by_id", flow_id=flow.id)
    assert result["request"]["headers"] == {"cookie": "a=1; b=2"}
    assert result["response"]["trailers"] == {"grpc-status": "7"}


async def test_hosts_have_names(proxy: Proxy, origin: Origin) -> None:
    """Transparent proxies only learn the IP address. The name is in the request."""
    await proxy.fetch(origin.url("/a"), headers={"Host": "example.test"})
    (flow,) = await proxy.flows(url_pattern="example\\.test")
    assert flow["url"] == "http://example.test/a"
    assert flow["server_address"] == f"127.0.0.1:{origin.port}"
    # What it was sent to can be found as well.
    assert len(await proxy.flows(url_pattern="127\\.0\\.0\\.1")) == 1


async def test_bytes_that_are_not_utf8(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = answer(b"ok", "X-Name: café", "Content-Type: text/plain")
    async with proxy.connect() as (reader, writer):
        request = f"GET {origin.url()} HTTP/1.1\r\nX-Name: naïve\r\n\r\n"
        writer.write(request.encode("latin-1"))
        await reader.readuntil(b"ok")
    (flow,) = await proxy.flows()
    result = await proxy.call("get_flow_by_id", flow_id=flow["id"])
    assert result["request"]["headers"]["X-Name"] == "naïve"
    assert result["response"]["headers"]["X-Name"] == "café"
    result = await proxy.call("search_flows", pattern="x-name: café")
    assert result["total"] == 1


async def test_progress_and_failure(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = never
    client = asyncio.create_task(proxy.fetch(origin.url()))
    await until(lambda: origin.received)
    (flow,) = await proxy.flows()
    assert (flow["state"], flow["status_code"]) == ("in_progress", None)
    assert flow["duration_ms"] is None
    result = await proxy.refused("get_flow_response", flow_id=flow["id"])
    assert result["error"] == f"No response yet for flow: {flow['id']}"

    client.cancel()
    stored = proxy.addon._storage.get(flow["id"])
    await until(lambda: stored and stored.error)

    (flow,) = await proxy.flows()
    assert (flow["state"], flow["error"]) == ("failed", "Client disconnected.")
    result = await proxy.refused("get_flow_response", flow_id=flow["id"])
    assert result["error"] == "The request failed: Client disconnected."


async def test_response_that_is_still_arriving(proxy: Proxy, origin: Origin) -> None:
    more = asyncio.Event()

    async def half(exchange: Exchange) -> None:
        exchange.writer.write(OK.replace(b"Length: 2", b"Length: 4"))
        await more.wait()
        exchange.writer.write(b"ok")

    origin.answers["/"] = half
    client = asyncio.create_task(proxy.fetch(origin.url()))
    await until(lambda: proxy.addon._storage.count())
    (flow,) = await proxy.flows()
    stored = proxy.addon._storage.get(flow["id"])
    assert isinstance(stored, http.HTTPFlow)
    await until(lambda: stored.response)

    response = await proxy.call("get_flow_response", flow_id=flow["id"])
    assert response["status_code"] == 200
    assert (response["body"], response["body_note"]) == (None, "Still arriving.")
    more.set()
    await client
    response = await proxy.call("get_flow_response", flow_id=flow["id"])
    assert response["body"] == "okok"


async def test_upload_that_breaks_off(proxy: Proxy, origin: Origin) -> None:
    async with proxy.connect() as (_, writer):
        writer.write(
            f"POST {origin.url()} HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc".encode()
        )
        await until(lambda: proxy.addon._storage.count())
        (flow,) = await proxy.flows()
        assert flow["state"] == "in_progress"
    stored = proxy.addon._storage.get(flow["id"])
    await until(lambda: stored and stored.error)
    result = await proxy.call("get_flow_by_id", flow_id=flow["id"])
    assert result["state"] == "failed"
    assert result["response"] is None
    assert result["request"]["body_note"] == "Incomplete: the connection failed."


async def test_streamed_body(start_proxy: StartProxy, origin: Origin) -> None:
    more = asyncio.Event()

    async def half(exchange: Exchange) -> None:
        exchange.writer.write(answer(b"x" * 5000)[:-1])
        await more.wait()
        exchange.writer.write(b"x")

    origin.answers["/"] = half
    async with start_proxy(stream_large_bodies="1k") as proxy:
        client = asyncio.create_task(proxy.fetch(origin.url()))
        await until(lambda: proxy.addon._storage.count())
        (flow,) = await proxy.flows()
        stored = proxy.addon._storage.get(flow["id"])
        assert isinstance(stored, http.HTTPFlow)
        await until(lambda: stored.response)
        for state in ("in_progress", "complete"):
            result = await proxy.call("get_flow_by_id", flow_id=flow["id"])
            assert result["state"] == state
            assert result["response"]["body"] is None
            assert "store_streamed_bodies" in result["response"]["body_note"]
            more.set()
            await client


async def test_flow_that_was_saved_too_early(proxy: Proxy) -> None:
    response = tutils.tresp(content=None, timestamp_end=None)
    flow = tflow.tflow(resp=response)
    flow.live = False
    await proxy.load(flow)
    result = await proxy.call("get_flow_by_id", flow_id=flow.id)
    assert result["state"] == "incomplete"
    assert "was saved before" in result["response"]["body_note"]


# --- Bodies ------------------------------------------------------------------


async def test_read_a_long_body_in_parts(proxy: Proxy, origin: Origin) -> None:
    text = "".join(f"line {i} é\n" for i in range(3000))
    origin.answers["/"] = answer(text.encode())
    flow_id = await proxy.capture(origin.url())

    part = (await proxy.call("get_flow_by_id", flow_id=flow_id))["response"]
    assert part["body"] == text[:10240]
    assert part["body_size"] == len(text.encode())
    assert part["body_note"] == (
        f"Characters 0 to 10240 of {len(text)}. "
        "Continue with get_flow_response and body_offset 10240."
    )
    body = part["body"]
    while "Continue" in part.get("body_note", ""):
        part = await proxy.call(
            "get_flow_response", flow_id=flow_id, body_offset=len(body)
        )
        body += part["body"]
    assert body == text

    part = await proxy.call("get_flow_response", flow_id=flow_id, body_offset=10**6)
    assert part["body"] == ""
    result = await proxy.call("get_flow_by_id", flow_id=flow_id, body_limit=0)
    assert result["response"]["body"] == ""


async def test_binary_body(proxy: Proxy, origin: Origin) -> None:
    data = bytes(range(256)) * 100
    origin.answers["/"] = answer(data, "Content-Type: application/x-thing")
    flow_id = await proxy.capture(origin.url(), "POST", content=data)

    for tool in ("get_flow_request", "get_flow_response"):
        result = await proxy.call(tool, flow_id=flow_id)
        assert result["body"] is None
        assert result["body_size"] == len(data)
        assert "Binary data" in result["body_note"]
        assert 'body_encoding "base64"' in result["body_note"]
        result = await proxy.call(
            tool, flow_id=flow_id, body_encoding="base64", body_limit=100_000
        )
        assert base64.b64decode(result["body"]) == data
        result = await proxy.call(
            tool,
            flow_id=flow_id,
            body_encoding="base64",
            body_offset=1000,
            body_limit=500,
        )
        assert base64.b64decode(result["body"]) == data[1000:1500]
        assert result["body_note"].startswith("Bytes 1000 to 1500 of 25600.")


async def test_binary_formats_are_decoded(proxy: Proxy, origin: Origin) -> None:
    protobuf = b"\x0a\x05hello\x10\x96\x01"
    origin.answers["/"] = answer(protobuf, "Content-Type: application/x-protobuf")
    flow_id = await proxy.capture(origin.url())
    response = await proxy.call("get_flow_response", flow_id=flow_id)
    assert "hello" in response["body"]
    assert "150" in response["body"]
    assert "Decoded as" in response["body_note"]


@pytest.mark.parametrize(
    ("content_type", "body", "text"),
    [
        ("text/html; charset=iso-8859-1", "é".encode("latin-1"), "é"),
        ("text/plain; charset=shift_jis", "日本".encode("shift_jis"), "日本"),
        ("text/plain; charset=utf-16le", "é".encode("utf-16-le"), "é"),
        ("text/plain", "é".encode(), "é"),
        ("text/plain", b"caf\xe9", "café"),
        ("text/plain; charset=no-such-charset", b"a", "a"),
        ("text/plain; charset=rot13", b"caf\xe9", "café"),
        (
            "text/html",
            '<meta charset="windows-1251">Привет'.encode("windows-1251"),
            '<meta charset="windows-1251">Привет',
        ),
        # UTF-8 with a control character, and with one wrong byte
        ("text/plain", "é \x1b[0m".encode(), "é \x1b[0m"),
        ("text/csv", "é 日本 ".encode() + b"\xe9", "é 日本 é"),
        ("application/octet-stream", b"plain text", "plain text"),
    ],
)
async def test_charsets(
    proxy: Proxy, origin: Origin, content_type: str, body: bytes, text: str
) -> None:
    origin.answers["/"] = answer(body, f"Content-Type: {content_type}")
    flow_id = await proxy.capture(origin.url())
    response = await proxy.call("get_flow_response", flow_id=flow_id)
    assert response["body"] == text
    assert response["body_size"] == len(body)
    assert "body_note" not in response
    result = await proxy.call("search_flows", pattern=text[:1], include_bodies=True)
    assert result["total"] == 1


@pytest.mark.parametrize("name", ["gzip", "br", "zstd", "deflate"])
async def test_compressed_body(proxy: Proxy, origin: Origin, name: str) -> None:
    compressed = encoding.encode(b"hello " * 100, name)
    assert isinstance(compressed, bytes)
    origin.answers["/"] = answer(compressed, f"Content-Encoding: {name}")
    flow_id = await proxy.capture(origin.url())
    response = await proxy.call("get_flow_response", flow_id=flow_id)
    assert response["body"] == "hello " * 100
    assert response["body_size"] == 600
    result = await proxy.call("search_flows", pattern="(hello )+", include_bodies=True)
    assert result["total"] == 1


@pytest.mark.parametrize("name", ["gzip", "rot13", "nonsense"])
async def test_wrong_content_encoding(proxy: Proxy, name: str) -> None:
    flow = tflow.tflow(resp=tutils.tresp(content=b"plain"))
    assert flow.response is not None
    flow.response.headers["Content-Encoding"] = name
    await proxy.load(flow)
    response = await proxy.call("get_flow_response", flow_id=flow.id)
    assert response["body"] == "plain"


async def test_compression_that_mitmproxy_does_not_know(
    proxy: Proxy, origin: Origin
) -> None:
    body = gzip.compress(b"hello")
    origin.answers["/"] = answer(
        body, "Content-Encoding: x-gzip", "Content-Type: text/plain"
    )
    flow_id = await proxy.capture(origin.url())
    response = await proxy.call("get_flow_response", flow_id=flow_id)
    assert response["body"] is None
    assert "Still compressed" in response["body_note"]
    assert "x-gzip" in response["body_note"]


async def test_upload_of_a_form(proxy: Proxy, origin: Origin) -> None:
    photo = b"\x89PNG\r\n\r\n\0\xff\r\n"
    flow_id = await proxy.capture(
        origin.url(),
        "POST",
        data={"title": "Söndag"},
        files=[
            ("photo", ("a.png", photo, "image/png")),
            ("notes", ("b.txt", "A needle\r\n\r\nin a hayståck".encode())),
        ],
    )
    request = await proxy.call("get_flow_request", flow_id=flow_id)
    body = request["body"]
    assert 'name="title"\r\n\r\nSöndag\r\n--' in body
    assert 'filename="a.png"' in body
    assert f"\r\n\r\n<{len(photo)} bytes of binary data>\r\n--" in body
    assert "\r\n\r\nA needle\r\n\r\nin a hayståck\r\n--" in body
    assert "Files are left out" in request["body_note"]
    assert request["body_size"] == len(origin.last.body)

    # Found where the tools show it
    result = await proxy.call("search_flows", pattern="needle", include_bodies=True)
    (match,) = (flow["match"] for flow in result["flows"])
    offset = {"body_offset": match["body_offset"], "body_limit": 6}
    part = await proxy.call("get_flow_request", flow_id=flow_id, **offset)
    assert part["body"] == "needle"

    # Sending it back would send the placeholder as the file.
    new = {"flow_id": flow_id, "body": body.replace("Söndag", "Sunday")}
    refused = await proxy.refused("modify_and_send", **new)
    assert "only stands for a file" in refused["error"]
    exact = {"flow_id": flow_id, "body_encoding": "base64"}
    request = await proxy.call("get_flow_request", **exact)
    assert base64.b64decode(request["body"]) == origin.last.body
    await proxy.call("modify_and_send", **exact, body=request["body"])
    assert len(origin.received) == 2
    assert photo in origin.last.body


# --- Messages ----------------------------------------------------------------


async def test_websocket_messages(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = websocket_echo
    async with proxy.websocket(origin.url()) as (reader, writer):
        for text in (b"one", b"two", b"x" * 100):
            writer.write(websocket_frame(text, masked=True))
            assert await read_websocket_frame(reader) == text

        (flow,) = await proxy.flows()
        assert (flow["state"], flow["message_count"]) == ("in_progress", 6)
        result = await proxy.call("get_flow_messages", flow_id=flow["id"], limit=3)
        assert (result["type"], result["total"], result["count"]) == ("websocket", 6, 3)
        assert [(m["index"], m["from"], m["text"]) for m in result["messages"]] == [
            (0, "client", "one"),
            (1, "server", "one"),
            (2, "client", "two"),
        ]
        result = await proxy.call(
            "get_flow_messages", flow_id=flow["id"], offset=-1, message_limit=10
        )
        (message,) = result["messages"]
        assert (message["index"], message["text"]) == (5, "x" * 10)
        assert message["note"] == "Characters 0 to 10 of 100."
        assert message["size"] == 100
        result = await proxy.call("get_flow_messages", flow_id=flow["id"], offset=-99)
        assert result["count"] == 6

        result = await proxy.call("search_flows", pattern="two", include_bodies=True)
        where = {"in": "messages", "message_index": 2, "text": "two"}
        assert result["flows"][0]["match"] == where
        result = await proxy.call(
            "search_flows", pattern="one\ntwo", include_bodies=True
        )
        where = {"in": "messages", "text": "one\none\ntwo\ntwo\n" + "x" * 75}
        assert result["flows"][0]["match"] == where

    details = await proxy.call("get_flow_by_id", flow_id=flow["id"])
    assert details["websocket"]["message_count"] == 6


async def test_binary_messages(proxy: Proxy) -> None:
    flow = tflow.ttcpflow()
    flow.messages[0].content = b"\x01\x02\xffabc"
    flow.messages[1].content = b"\x01\xff" * 5000
    await proxy.load(flow)
    result = await proxy.call("get_flow_messages", flow_id=flow.id, limit=2)
    short, long = result["messages"]
    assert short["text"] == "\\x01\\x02\\xffabc"
    assert "note" not in short
    assert long["text"] == ("\\x01\\xff" * 100)[:500]
    assert long["note"] == "Only the first 500 characters."
    assert long["size"] == 10_000


async def test_text_messages_with_control_characters(proxy: Proxy) -> None:
    """SignalR and STOMP end their messages with one."""
    flow = tflow.twebsocketflow()
    assert flow.websocket is not None
    flow.websocket.messages[0].content = b'{"type": 6}\x1e'
    flow.websocket.messages[0].type = Opcode.TEXT
    await proxy.load(flow)
    result = await proxy.call("get_flow_messages", flow_id=flow.id, limit=1)
    assert result["messages"][0]["text"] == '{"type": 6}\x1e'


# --- The user's view ---------------------------------------------------------


async def test_marks(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url("/a"))
    await proxy.capture(origin.url("/b"))
    result = await proxy.call("mark_flow", flow_id=flow_id)
    assert result["marker"] == ":default:"
    (flow,) = await proxy.flows(marked=True)
    assert (flow["id"], flow["marked"]) == (flow_id, ":default:")
    await proxy.call("unmark_flow", flow_id=flow_id)
    assert await proxy.flows(marked=True) == []


async def test_what_the_user_wrote_is_shown(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    flow = proxy.addon._storage.get(flow_id)
    assert flow is not None
    flow.marked, flow.comment = ":red_circle:", "Look at this one"
    (summary,) = await proxy.flows(marked=True)
    assert summary["marked"] == ":red_circle:"
    assert summary["comment"] == "Look at this one"


async def test_clear_keeps_what_is_not_over(proxy: Proxy, origin: Origin) -> None:
    """mitmproxy's view ignores all news about flows that it doesn't have."""
    origin.answers["/"] = websocket_echo
    origin.answers["/slow"] = slow
    await proxy.fetch(origin.url("/done"))
    async with proxy.websocket(origin.url()) as (reader, writer):
        client = asyncio.create_task(proxy.fetch(origin.url("/slow")))
        await until(lambda: len(origin.received) == 3)
        result = await proxy.call("clear_flows")
        assert (result["cleared"], result["kept"]) == (1, {"in_progress": 2})
        await client
        writer.write(websocket_frame(b"hello", masked=True))
        await read_websocket_frame(reader)

        done, socket = await proxy.flows()
        assert (done["state"], done["response_size"]) == ("complete", 2)
        assert socket["message_count"] == 2


async def test_clear(proxy: Proxy, origin: Origin) -> None:
    await proxy.fetch(origin.url("/a"))
    await proxy.fetch(origin.url("/b"))
    result = await proxy.call("clear_flows")
    assert result == {"cleared": 2, "message": "Cleared 2 flows"}
    assert await proxy.flows() == []
    assert (await proxy.call("get_flow_count"))["count"] == 0
    await proxy.fetch(origin.url("/c"))
    assert paths(await proxy.flows()) == "c"


@pytest.mark.parametrize("start_proxy", ["mitmweb"], indirect=True)
async def test_tools_see_what_the_user_sees(proxy: Proxy, origin: Origin) -> None:
    view = proxy.master.addons.get("view")
    await proxy.fetch(origin.url("/a"))
    await proxy.fetch(origin.url("/b"))
    # A filter in the UI hides flows from the user, but they are still there.
    proxy.set(view_filter="~u /a")
    assert paths(await proxy.flows()) == "ba"
    proxy.set(view_filter=None)
    view.remove([view[0]])
    assert paths(await proxy.flows()) == "b"
    view.clear()
    assert await proxy.flows() == []


@pytest.mark.parametrize("start_proxy", ["mitmweb"], indirect=True)
async def test_clear_without_changing_the_view(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(mcp_view_sync_actions="replay") as proxy:
        await proxy.fetch(origin.url("/a"))
        await proxy.call("clear_flows")
        assert await proxy.flows() == []
        assert len(proxy.master.addons.get("view")) == 1
        await proxy.fetch(origin.url("/b"))
        assert paths(await proxy.flows()) == "b"
        assert len(proxy.master.addons.get("view")) == 2


async def test_limit(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy(mcp_max_flows=3) as proxy:
        for path in ("/a", "/b", "/c", "/d"):
            await proxy.fetch(origin.url(path))
        limit = (await proxy.call("get_flow_count"))["max_flows"]
        # The view of mitmproxy and mitmweb has no limit.
        assert limit == (3 if proxy.is_mitmdump else None)
        assert paths(await proxy.flows()) == ("dcb" if limit else "dcba")
        proxy.set(mcp_max_flows=2)
        assert paths(await proxy.flows()) == ("dc" if limit else "dcba")
        proxy.set(mcp_max_flows=50)
        assert paths(await proxy.flows()) == ("dc" if limit else "dcba")
        with pytest.raises(exceptions.OptionsError, match="at least 1"):
            proxy.set(mcp_max_flows=0)
        await proxy.fetch(origin.url("/e"))
        assert paths(await proxy.flows())[0] == "e"


async def test_focus_needs_the_console(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    program = "mitmdump" if proxy.is_mitmdump else "mitmweb"
    for tool, arguments in (
        ("focus_flow", {"flow_id": flow_id}),
        ("focus_flow_index", {"index": 0}),
    ):
        result = await proxy.refused(tool, **arguments)
        assert result["error"].endswith(f"This is {program}.")


@pytest.mark.parametrize("start_proxy", ["mitmweb"], indirect=True)
async def test_focus(
    proxy: Proxy, origin: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The console needs a terminal, but it has the same view.
    monkeypatch.setattr("mitmproxy_mcp.tools.flows.program", lambda: "mitmproxy")
    view = proxy.master.addons.get("view")
    ids = [await proxy.capture(origin.url(path)) for path in ("/a", "/b", "/c")]

    result = await proxy.call("focus_flow", flow_id=ids[1])
    assert (result["flow_id"], result["focus_index"]) == (ids[1], 1)
    assert view.focus.flow.id == ids[1]
    await proxy.call("focus_flow_index", index=-1)
    assert view.focus.flow.id == ids[2]
    result = await proxy.refused("focus_flow_index", index=3)
    assert result == {"error": "index out of bounds: 3", "view_length": 3}
    proxy.set(view_filter="~u /a")
    result = await proxy.refused("focus_flow", flow_id=ids[1])
    assert "hidden by the current view filter" in result["error"]


async def test_connect_requests_are_not_listed(proxy: Proxy, origin: Origin) -> None:
    async with proxy.connect() as (reader, writer):
        writer.write(f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n\r\n".encode())
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n")
        await reader.readuntil(b"ok")
    assert paths(await proxy.flows(type="all")) == "a"


async def test_failed_connection_is_listed(proxy: Proxy) -> None:
    async with httpx2.AsyncClient(proxy=proxy.address, trust_env=False) as client:
        await client.get("http://127.0.0.1:1/a")
    (flow,) = await proxy.flows()
    assert flow["state"] == "failed"
    assert "Connect call failed" in flow["error"]
