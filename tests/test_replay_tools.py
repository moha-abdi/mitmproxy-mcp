"""Replaying and sending requests. Checks what really arrives at the server."""

import asyncio
import base64
import gzip
import json
import time
from io import BytesIO
from typing import Any

import pytest
from mitmproxy.http import HTTPFlow
from mitmproxy.io import FlowReader

from .conftest import StartProxy
from .support import (
    OK,
    Exchange,
    Origin,
    Proxy,
    SecureOrigin,
    free_port,
    never,
    slow,
    until,
    websocket_echo,
)

TIMEOUT = 0.5


async def endless(exchange: Exchange) -> None:
    """An event stream that doesn't end."""
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"
    exchange.writer.write(head)
    while True:
        exchange.writer.write(b"data: tick\n\n")
        await exchange.writer.drain()
        await asyncio.sleep(0.05)


async def broken_off(exchange: Exchange) -> None:
    """Close the connection in the middle of the body."""
    exchange.writer.write(OK.replace(b"Length: 2", b"Length: 1000"))
    await exchange.writer.drain()
    exchange.writer.close()


# --- replay_request ----------------------------------------------------------


async def test_replay_in_place(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url("/a"), headers={"X-Test": "1"})
    origin.answers["/a"] = OK.replace(b"200 OK", b"418 Teapot")

    result = await proxy.call("replay_request", flow_id=flow_id)

    assert result["status"] == "success"
    assert result["status_code"] == 418
    assert result["new_flow_id"] == flow_id
    assert result["replayed_in_place"] is True
    assert result["response"]["body"] == "ok"
    assert origin.received[0] == origin.received[1]
    assert [f["status_code"] for f in await proxy.flows()] == [418]


async def test_replay_waits_for_the_whole_body(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    origin.answers["/"] = slow
    result = await proxy.call("replay_request", flow_id=flow_id)
    assert result["response"]["body"] == "ok"
    assert result["duration_ms"] > 150


async def test_marks_survive_a_failed_replay(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    origin.answers["/"] = never
    replay = asyncio.create_task(
        proxy.call("replay_request", flow_id=flow_id, timeout=TIMEOUT)
    )
    await until(lambda: len(origin.received) == 2)
    await proxy.call("mark_flow", flow_id=flow_id)
    assert (await replay)["status"] == "error"
    assert [f["id"] for f in await proxy.flows(marked=True)] == [flow_id]


async def test_replay_without_answer_keeps_what_was_captured(
    proxy: Proxy, origin: Origin
) -> None:
    flow_id = await proxy.capture(origin.url("/a"))
    other_id = await proxy.capture(origin.url("/b"))
    before = await proxy.call("get_flow_by_id", flow_id=flow_id)
    origin.answers["/a"] = never

    started = time.monotonic()
    result = await proxy.call("replay_request", flow_id=flow_id, timeout=TIMEOUT)

    assert time.monotonic() - started < TIMEOUT + 1
    assert result["status"] == "error"
    assert result["error"] == "No response within 0.5 seconds."
    assert result["status_code"] is None
    assert await proxy.call("get_flow_by_id", flow_id=flow_id) == before

    # Other requests are not held up, and the failed one isn't sent again later.
    result = await proxy.call("replay_request", flow_id=other_id)
    assert result["status"] == "success"
    origin.answers.clear()
    assert (await proxy.call("replay_request", flow_id=flow_id))["status_code"] == 200
    assert [r.path for r in origin.received] == ["/a", "/b", "/a", "/b", "/a"]


async def test_replay_to_a_server_that_is_down(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    flow = proxy.addon._storage.get(flow_id)
    assert isinstance(flow, HTTPFlow)
    flow.request.port = free_port()

    result = await proxy.call("replay_request", flow_id=flow_id)

    assert result["status"] == "error"
    assert "onnect" in result["error"]
    assert "response" not in result
    assert (await proxy.call("get_flow_response", flow_id=flow_id))["body"] == "ok"


async def test_replay_of_an_endless_stream(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    closed = asyncio.Event()

    async def stream(exchange: Exchange) -> None:
        try:
            await endless(exchange)
        finally:
            closed.set()

    origin.answers["/"] = stream
    result = await proxy.call("replay_request", flow_id=flow_id, timeout=TIMEOUT)

    assert result["status"] == "error"
    assert result["error"] == "The response did not end within 0.5 seconds."
    assert result["status_code"] == 200
    assert result["response"]["body"].startswith("data: tick\n\ndata: tick\n\n")
    assert "Incomplete" in result["response"]["body_note"]
    async with asyncio.timeout(20):
        await closed.wait()


async def test_replay_that_breaks_off(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    origin.answers["/"] = broken_off
    result = await proxy.call("replay_request", flow_id=flow_id)
    assert result["status"] == "error"
    assert "2 bytes, expected 1000" in result["error"]
    assert result["response"]["body"] == "ok"
    assert (await proxy.flows())[0]["state"] == "failed"


async def test_cancelled_replay_keeps_what_was_captured(
    proxy: Proxy, origin: Origin
) -> None:
    flow_id = await proxy.capture(origin.url())
    origin.answers["/"] = never
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.3):
            await proxy.call("replay_request", flow_id=flow_id)

    flow = proxy.addon._storage.get(flow_id)
    assert isinstance(flow, HTTPFlow)
    await until(lambda: flow.response is not None and not flow.live)
    assert flow.error is None
    origin.answers.clear()
    result = await proxy.call("replay_request", flow_id=flow_id)
    assert result["status"] == "success"


async def test_nothing_is_sent_after_a_timeout(
    proxy: Proxy, origin: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    class SlowScript:
        def __init__(self) -> None:
            self.finish = asyncio.Event()

        async def request(self, flow: HTTPFlow) -> None:
            await self.finish.wait()

    monkeypatch.setattr("mitmproxy_mcp.replay._GRACE", 0.1)
    flow_id = await proxy.capture(origin.url("/captured"))
    script = SlowScript()
    proxy.master.addons.add(script)
    result = await proxy.call("send_request", url=origin.url(), timeout=0.2)
    assert result["status"] == "error"
    result = await proxy.call("replay_request", flow_id=flow_id, timeout=0.2)
    assert result["status"] == "error"
    script.finish.set()
    await asyncio.sleep(0.1)
    assert [request.path for request in origin.received] == ["/captured"]
    assert (await proxy.call("get_flow_response", flow_id=flow_id))["body"] == "ok"


async def test_user_can_revert_a_replay(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    origin.answers["/"] = OK.replace(b"200 OK", b"500 Oops")
    await proxy.call("replay_request", flow_id=flow_id)
    flow = proxy.addon._storage.get(flow_id)
    assert isinstance(flow, HTTPFlow) and flow.response is not None
    assert flow.response.status_code == 500
    flow.revert()
    assert flow.id == flow_id
    assert flow.response.status_code == 200


async def test_replay_of_a_request_in_progress_is_refused(
    proxy: Proxy, origin: Origin
) -> None:
    origin.answers["/"] = slow
    client = asyncio.create_task(proxy.fetch(origin.url()))
    await until(lambda: origin.received)
    (flow,) = await proxy.flows()

    result = await proxy.refused("replay_request", flow_id=flow["id"])

    assert "live flow" in result["error"]
    assert "modify_and_send" in result["error"]
    assert (await client).status_code == 200
    (flow,) = await proxy.flows()
    assert "error" not in flow
    assert len(origin.received) == 1


async def test_replay_is_not_paused_by_the_intercept_filter(
    proxy: Proxy, origin: Origin
) -> None:
    flow_id = await proxy.capture(origin.url())
    await proxy.call("set_intercept_filter", filter="~all")
    result = await proxy.call("replay_request", flow_id=flow_id, timeout=2)
    assert result["status"] == "success"


async def test_replay_out_of_place(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy(mcp_view_sync_actions="none") as proxy:
        flow_id = await proxy.capture(origin.url())
        origin.answers["/"] = OK.replace(b"200 OK", b"500 Oops")

        result = await proxy.call("replay_request", flow_id=flow_id)

        assert result["replayed_in_place"] is False
        assert result["new_flow_id"] != flow_id
        assert [f["status_code"] for f in await proxy.flows()] == [500, 200]
        view = proxy.master.addons.get("view")
        if view is not None:
            assert [flow.id for flow in view] == [flow_id]


async def test_failed_replay_out_of_place_has_no_old_response(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(mcp_view_sync_actions="none") as proxy:
        flow_id = await proxy.capture(origin.url())
        origin.answers["/"] = never
        result = await proxy.call("replay_request", flow_id=flow_id, timeout=TIMEOUT)
        assert result["status"] == "error"
        assert result["status_code"] is None
        assert "response" not in result


# --- modify_and_send ---------------------------------------------------------


async def test_modify_changes_only_what_was_asked(proxy: Proxy, origin: Origin) -> None:
    headers = [
        ("X-Repeated", "one"),
        ("X-Repeated", "two"),
        ("X-Latin", b"caf\xe9"),
        ("Cookie", "a=1; b=2"),
        ("X-Change", "old"),
    ]
    flow_id = await proxy.capture(origin.url("/a?b=1&b=2"), headers=headers)

    result = await proxy.call(
        "modify_and_send", flow_id=flow_id, headers={"x-change": "new José"}
    )

    assert result["status"] == "success"
    before, after = origin.received
    assert after.head == before.head.replace(b"old", b"new Jos\xc3\xa9")
    assert result["original_flow_id"] == flow_id
    assert result["modifications"]["headers_added"] == ["x-change"]
    newest, original = await proxy.flows()
    assert newest["id"] == result["new_flow_id"]
    assert original["id"] == flow_id


async def test_modify_removes_headers(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    names = ["user-agent", "Accept", "host", "X-Not-There"]
    result = await proxy.call("modify_and_send", flow_id=flow_id, remove_headers=names)
    assert origin.last.header("User-Agent") == []
    assert origin.last.header("Accept") == []
    # Or a typo looks like a request that works without this header.
    assert result["modifications"]["headers_removed"] == names[:3]
    assert result["modifications"]["headers_not_found"] == ["X-Not-There"]


async def test_repeated_headers(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url(), headers=[("X-A", "1"), ("X-A", "2")])
    shown = await proxy.call("get_flow_request", flow_id=flow_id)
    assert shown["headers"]["X-A"] == ["1", "2"]
    headers = {"X-A": ["1", "3"], "x-b": ["4", "5"]}
    await proxy.call("modify_and_send", flow_id=flow_id, headers=headers)
    assert origin.last.header("X-A") == ["1", "3"]
    assert origin.last.header("X-B") == ["4", "5"]
    await proxy.call("send_request", url=origin.url(), headers={"Host": ["a", "b"]})
    assert origin.last.header("Host") == ["a", "b"]


async def test_modify_method_url_and_body(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url("/a"), "POST", content=b"old body")
    result = await proxy.call(
        "modify_and_send",
        flow_id=flow_id,
        method="put",
        url=origin.url("/b/../c?d=1#fragment"),
        body='{"new": "é"}',
    )
    assert result["status"] == "success"
    assert origin.last.line == "PUT /b/../c?d=1 HTTP/1.1"
    assert origin.last.body == '{"new": "é"}'.encode()
    assert origin.last.header("Content-Length") == ["13"]
    assert result["modifications"]["body_modified"] is True


async def test_modify_ignores_a_copied_content_length(
    proxy: Proxy, origin: Origin
) -> None:
    flow_id = await proxy.capture(origin.url(), "POST", content=b"long old body")
    result = await proxy.call(
        "modify_and_send",
        flow_id=flow_id,
        headers={"Content-Length": "13", "X-A": "b"},
        body="short",
    )
    assert result["status"] == "success"
    assert origin.last.body == b"short"


async def test_modify_keeps_compressed_bodies_intact(
    proxy: Proxy, origin: Origin
) -> None:
    body = gzip.compress(b'{"event": "login"}')
    headers = {"Content-Encoding": "gzip"}
    flow_id = await proxy.capture(origin.url(), "POST", content=body, headers=headers)

    await proxy.call("modify_and_send", flow_id=flow_id, headers={"X-A": "b"})
    assert origin.last.body == body

    await proxy.call("modify_and_send", flow_id=flow_id, body="new")
    assert gzip.decompress(origin.last.body) == b"new"


@pytest.mark.parametrize(
    ("content_type", "text", "charset"),
    [
        ("text/plain; charset=iso-8859-1", "é", "iso-8859-1"),
        ('text/plain; charset="UTF-16"', "é", "utf-16"),
        ("text/html", '<meta charset="windows-1251">Привет', "windows-1251"),
        ("text/plain", "é", "iso-8859-1"),
        ("text/plain; charset=nonsense", "é", "utf-8"),
        ("application/json", '{"a": "é"}', "utf-8"),
    ],
)
async def test_modify_keeps_the_charset(
    proxy: Proxy, origin: Origin, content_type: str, text: str, charset: str
) -> None:
    flow_id = await proxy.capture(
        origin.url(),
        "POST",
        content=text.encode(charset),
        headers={"Content-Type": content_type},
    )
    shown = await proxy.call("get_flow_request", flow_id=flow_id)
    assert shown["body"].removeprefix("\ufeff") == text
    await proxy.call("modify_and_send", flow_id=flow_id, body=shown["body"] + "!")
    assert origin.last.body == f"{text}!".encode(charset)
    assert origin.last.header("Content-Type") == [content_type]


async def test_modify_with_text_that_the_charset_does_not_have(
    proxy: Proxy, origin: Origin
) -> None:
    content_type = "multipart/form-data; charset=iso-8859-1; boundary=x"
    flow_id = await proxy.capture(
        origin.url(), "POST", content=b"--x--", headers={"Content-Type": content_type}
    )
    await proxy.call("modify_and_send", flow_id=flow_id, body="日本")
    assert origin.last.body.decode() == "日本"
    assert origin.last.header("Content-Type") == [
        "multipart/form-data; boundary=x; charset=utf-8"
    ]


async def test_modify_with_a_charset_as_content_encoding(
    proxy: Proxy, origin: Origin
) -> None:
    """Some servers and clients mix the two up."""
    flow_id = await proxy.capture(
        origin.url(), "POST", content=b"old", headers={"Content-Encoding": "UTF-8"}
    )
    assert (await proxy.call("get_flow_request", flow_id=flow_id))["body"] == "old"
    await proxy.call("modify_and_send", flow_id=flow_id, body="new")
    assert origin.last.body == b"new"


async def test_length_is_always_sent(proxy: Proxy, origin: Origin) -> None:
    """Without it, servers take the body for the next request, or wait for one."""
    flow_id = await proxy.capture(origin.url(), "POST", content=b"old")
    await proxy.call(
        "modify_and_send", flow_id=flow_id, remove_headers=["Content-Length"]
    )
    assert origin.last.header("Content-Length") == ["3"]
    assert origin.last.body == b"old"

    flow_id = await proxy.capture(origin.url())
    await proxy.call("modify_and_send", flow_id=flow_id, method="POST")
    assert origin.last.header("Content-Length") == ["0"]


async def test_length_that_was_not_captured(proxy: Proxy, origin: Origin) -> None:
    async with proxy.connect() as (reader, writer):
        head = f"POST {origin.url()} HTTP/1.1\r\nHost: example.test\r\n\r\n"
        writer.write(head.encode())
        await reader.readuntil(b"ok")
    (flow,) = await proxy.flows()
    await proxy.call("modify_and_send", flow_id=flow["id"])
    assert origin.received[1] == origin.received[0]


async def test_modify_sends_binary_bodies(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url(), "POST", content=b"\0\xff")
    shown = await proxy.call(
        "get_flow_request", flow_id=flow_id, body_encoding="base64"
    )
    await proxy.call(
        "modify_and_send",
        flow_id=flow_id,
        body=base64.b64encode(base64.b64decode(shown["body"]) + b"\1").decode(),
        body_encoding="base64",
    )
    assert origin.last.body == b"\0\xff\1"

    result = await proxy.refused(
        "modify_and_send", flow_id=flow_id, body="?", body_encoding="base64"
    )
    assert "base64" in result["error"]


async def test_modify_keeps_the_host_name_of_a_request_to_an_ip_address(
    proxy: Proxy, origin: Origin
) -> None:
    host = f"App.example:{origin.port}"
    flow_id = await proxy.capture(origin.url("/a"), headers={"Host": host})
    (flow,) = await proxy.flows()
    assert flow["url"] == f"http://{host}/a"

    for url in (f"http://{host}/b", origin.url("/b")):
        result = await proxy.call("modify_and_send", flow_id=flow_id, url=url)
        assert result["status"] == "success"
        assert origin.last.path == "/b"
        assert origin.last.header("Host") == [host]


async def test_modify_can_go_to_another_server(proxy: Proxy, origin: Origin) -> None:
    async with Origin().running() as other:
        flow_id = await proxy.capture(origin.url("/a"), headers={"X-A": "b"})
        await proxy.call("modify_and_send", flow_id=flow_id, url=other.url("/b"))
        assert other.last.line == "GET /b HTTP/1.1"
        assert other.last.header("Host") == [f"127.0.0.1:{other.port}"]
        assert other.last.header("X-A") == ["b"]


async def test_host_header_can_be_set_freely(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url())
    await proxy.call("modify_and_send", flow_id=flow_id, headers={"host": "evil.test"})
    assert origin.last.header("Host") == ["evil.test"]
    await proxy.call("send_request", url=origin.url(), headers={"Host": "evil.test"})
    assert origin.last.header("Host") == ["evil.test"]
    await proxy.call("modify_and_send", flow_id=flow_id, remove_headers=["Host"])
    assert origin.last.header("Host") == []


async def test_host_header_in_reverse_mode(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(mode=f"reverse:{origin.url('')}") as proxy:
        await proxy.fetch(origin.url())
        (flow,) = await proxy.flows()
        await proxy.call(
            "modify_and_send", flow_id=flow["id"], headers={"Host": "evil.test"}
        )
        assert origin.last.header("Host") == ["evil.test"]


async def test_modify_a_paused_request(proxy: Proxy, origin: Origin) -> None:
    await proxy.call("set_intercept_filter", filter="~q")
    client = asyncio.create_task(proxy.fetch(origin.url("/a")))
    await until(lambda: proxy.addon._storage.paused())
    (paused,) = await proxy.flows()

    result = await proxy.call("modify_and_send", flow_id=paused["id"])

    assert result["status"] == "success"
    assert (await proxy.call("get_intercepted_flows"))["count"] == 1
    await proxy.call("resume_all")
    assert (await client).status_code == 200


async def test_missing_bodies_are_not_sent_as_empty(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(stream_large_bodies="1") as proxy:
        flow_id = await proxy.capture(origin.url(), "POST", content=b"streamed")
        for tool in ("modify_and_send", "replay_request"):
            result = await proxy.refused(tool, flow_id=flow_id)
            assert "store_streamed_bodies" in result["error"]
        assert len(origin.received) == 1

        result = await proxy.call("modify_and_send", flow_id=flow_id, body="new")
        assert result["status"] == "success"
        assert origin.last.body == b"new"


async def test_redaction_placeholders_are_not_sent(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(mcp_redact=True) as proxy:
        flow_id = await proxy.capture(
            origin.url(), headers={"Authorization": "Bearer abc123def456"}
        )
        shown = (await proxy.call("get_flow_request", flow_id=flow_id))["headers"]
        assert shown["Authorization"] == "Bearer [REDACTED]"

        result = await proxy.refused("modify_and_send", flow_id=flow_id, headers=shown)
        assert "Authorization" in result["error"]
        copied: list[dict[str, Any]] = [
            {"url": origin.url("/?token=%5BREDACTED%5D")},
            {"body": "token=[REDACTED]"},
            {
                "body": base64.b64encode(b"\xfftoken=[REDACTED]").decode(),
                "body_encoding": "base64",
            },
        ]
        for changes in copied:
            await proxy.refused("modify_and_send", flow_id=flow_id, **changes)
        assert len(origin.received) == 1

        await proxy.call("modify_and_send", flow_id=flow_id, headers={"X-A": "b"})
        assert origin.last.header("Authorization") == ["Bearer abc123def456"]


async def test_websocket_handshake(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = websocket_echo
    result = await proxy.call(
        "send_request",
        url=origin.url(),
        headers={
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
        },
    )
    assert result["status_code"] == 101
    assert result["status"] == "success"
    again = await proxy.call("modify_and_send", flow_id=result["flow_id"])
    assert again["status_code"] == 101
    assert not any(f.live for f in proxy.addon._storage.all())


# --- send_request ------------------------------------------------------------


async def test_send_request(proxy: Proxy, origin: Origin) -> None:
    result = await proxy.call(
        "send_request",
        method="post",
        url=origin.url("/a"),
        headers={"X-A": "b", "User-Agent": "test"},
        body="body",
    )
    assert result["status"] == "success"
    assert result["status_code"] == 200
    assert result["response"]["body"] == "ok"
    assert origin.last.head.decode().splitlines() == [
        "POST /a HTTP/1.1",
        f"Host: 127.0.0.1:{origin.port}",
        "User-Agent: test",
        "Accept: */*",
        "X-A: b",
        "content-length: 4",
        "",
    ]
    (flow,) = await proxy.flows()
    assert flow["id"] == result["flow_id"]
    assert flow["is_replay"] == "request"


async def test_send_request_without_body(proxy: Proxy, origin: Origin) -> None:
    await proxy.call("send_request", url=origin.url())
    assert origin.last.header("Content-Length") == []
    assert origin.last.header("User-Agent")[0].startswith("mitmproxy-mcp/")
    await proxy.call("send_request", method="POST", url=origin.url())
    assert origin.last.header("Content-Length") == ["0"]


@pytest.mark.parametrize(
    ("path", "sent"),
    [
        ("", "/"),
        ("?a=b", "/?a=b"),
        ("/a/../../etc/passwd", "/a/../../etc/passwd"),
        ("//a//b", "//a//b"),
        ("/%2e%2E/%zz", "/%2e%2E/%zz"),
        ("/hello world?q=é", "/hello%20world?q=%C3%A9"),
        ("/a?x={}|<>[]\"'", "/a?x={}|<>[]\"'"),
        ("/a\r\nX-Injected: 1", "/a%0D%0AX-Injected:%201"),
    ],
)
async def test_paths_arrive_as_written(
    proxy: Proxy, origin: Origin, path: str, sent: str
) -> None:
    result = await proxy.call("send_request", url=origin.url(path))
    assert result["status"] == "success"
    assert origin.last.line == f"GET {sent} HTTP/1.1"


@pytest.mark.parametrize(
    "url",
    [
        "example.test",
        "ftp://example.test/",
        "http://",
        "http://a:99999/",
        "http://a b/",
    ],
)
async def test_invalid_urls(proxy: Proxy, url: str) -> None:
    assert "URL" in (await proxy.refused("send_request", url=url))["error"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"method": "GET /"},
        {"method": "CONNECT"},
        {"headers": {"X A": "b"}},
        {"headers": {"X-A": "b\r\nX-B: c"}},
        {"headers": {"X-A": ["b", "c\n"]}},
        {"headers": {"X-A": 1}},
        {"timeout": 0},
        {"timeout": 1000},
    ],
)
async def test_invalid_requests(
    proxy: Proxy, origin: Origin, arguments: dict[str, object]
) -> None:
    await proxy.refused("send_request", url=origin.url(), **arguments)
    assert origin.received == []


async def test_ipv6_addresses(proxy: Proxy) -> None:
    host = f"[::1]:{free_port()}"  # Nobody is there.
    result = await proxy.call("send_request", url=f"http://{host}/a")
    assert result["url"] == f"http://{host}/a"
    shown = await proxy.call("get_flow_request", flow_id=result["flow_id"])
    assert shown["url"] == f"http://{host}/a"
    assert shown["headers"]["Host"] == host
    await proxy.call("modify_and_send", flow_id=result["flow_id"], url=shown["url"])


async def test_credentials_in_the_url(proxy: Proxy, origin: Origin) -> None:
    url = origin.url().replace("//", "//alice:p%40ss@")
    result = await proxy.call("send_request", url=url)
    expected = base64.b64encode(b"alice:p@ss").decode()
    assert origin.last.header("Authorization") == [f"Basic {expected}"]
    assert result["url"] == origin.url()


async def test_several_requests_at_once(proxy: Proxy, origin: Origin) -> None:
    everyone = asyncio.Barrier(5)

    async def answer_all_together(exchange: Exchange) -> None:
        await everyone.wait()
        exchange.writer.write(OK)

    origin.answers["/"] = answer_all_together
    results = await asyncio.gather(
        *(proxy.call("send_request", url=origin.url()) for _ in range(5))
    )
    assert [r["status_code"] for r in results] == [200] * 5
    assert len(origin.received) == 5


async def test_set_cookie_headers_stay_apart(proxy: Proxy, origin: Origin) -> None:
    cookies = b"Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2\r\nContent-Type"
    origin.answers["/"] = OK.replace(b"Content-Type", cookies)
    result = await proxy.call("send_request", url=origin.url())
    assert result["response"]["headers"]["Set-Cookie"] == ["a=1; Path=/", "b=2"]


async def test_long_responses_are_cut(proxy: Proxy, origin: Origin) -> None:
    body = b"x" * 5000
    origin.answers["/"] = OK.replace(b": 2", b": 5000").removesuffix(b"ok") + body
    # Some clients write whole numbers like this.
    result = await proxy.call("send_request", url=origin.url(), body_limit=2e3)
    assert len(result["response"]["body"]) == 2000
    assert result["response"]["body_size"] == 5000
    assert "body_offset 2000" in result["response"]["body_note"]


async def test_scripts_and_options_apply(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(modify_headers=["/~q/X-Added/yes"]) as proxy:
        await proxy.call("send_request", url=origin.url())
        assert origin.last.header("X-Added") == ["yes"]


async def test_upstream_proxy_gets_the_whole_url(
    start_proxy: StartProxy, origin: Origin
) -> None:
    # The origin plays the upstream proxy here. The server doesn't exist.
    mode = f"upstream:{origin.url('')}"
    async with start_proxy(mode=mode, upstream_auth="user:pass") as proxy:
        result = await proxy.call("send_request", url="http://example.test/a?b=c")
        assert result["status"] == "success"
        assert origin.last.line == "GET http://example.test/a?b=c HTTP/1.1"
        assert origin.last.header("Proxy-Authorization") == ["Basic dXNlcjpwYXNz"]
        await proxy.call("modify_and_send", flow_id=result["flow_id"])
        await proxy.call("replay_request", flow_id=result["flow_id"])
        assert origin.received == [origin.received[0]] * 3


async def test_requests_outside_the_view(
    start_proxy: StartProxy, origin: Origin
) -> None:
    async with start_proxy(mcp_view_sync_actions="clear") as proxy:
        result = await proxy.call("send_request", url=origin.url())
        assert (await proxy.flows())[0]["id"] == result["flow_id"]
        view = proxy.master.addons.get("view")
        assert view is None or len(view) == 0


# --- HTTPS and HTTP/2 --------------------------------------------------------


async def test_certificates_are_checked(
    start_proxy: StartProxy, secure_origin: SecureOrigin
) -> None:
    url = f"https://127.0.0.1:{secure_origin.port}/"
    headers = {"Host": "example.test"}
    async with start_proxy() as proxy:
        result = await proxy.call("send_request", url=url, headers=headers)
        assert result["status"] == "error"
        assert "ertificate verify failed" in result["error"]
        assert secure_origin.received == []
    async with start_proxy(ssl_insecure=True) as proxy:
        result = await proxy.call("send_request", url=url, headers=headers)
        assert result["status_code"] == 200


async def test_http2(start_proxy: StartProxy, secure_origin: SecureOrigin) -> None:
    trusted = str(secure_origin.certificate)
    async with start_proxy(ssl_verify_upstream_trusted_ca=trusted) as proxy:
        result = await proxy.call(
            "send_request",
            url=f"https://127.0.0.1:{secure_origin.port}/a",
            headers={"Host": "example.test", "X-Mixed-Case": "1"},
        )
        assert result["status"] == "success"
        assert result["response"]["http_version"] == "HTTP/2.0"
        assert secure_origin.server_names == ["example.test"]
        assert dict(secure_origin.received[0]) == {
            ":method": "GET",
            ":scheme": "https",
            ":path": "/a",
            ":authority": "example.test",
            "user-agent": dict(secure_origin.received[0])["user-agent"],
            "accept": "*/*",
            "x-mixed-case": "1",
        }


async def test_server_name_stays_when_only_the_host_header_changes(
    start_proxy: StartProxy, secure_origin: SecureOrigin
) -> None:
    trusted = str(secure_origin.certificate)
    async with start_proxy(ssl_verify_upstream_trusted_ca=trusted) as proxy:
        url = f"https://127.0.0.1:{secure_origin.port}/"
        sent = await proxy.call(
            "send_request", url=url, headers={"Host": "example.test"}
        )
        # As captured in transparent mode, where the name is only known from TLS.
        flow = proxy.addon._storage.get(sent["flow_id"])
        assert flow is not None
        flow.client_conn.sni = "example.test"

        result = await proxy.call(
            "modify_and_send", flow_id=flow.id, headers={"Host": "evil.test"}
        )

        assert result["status"] == "success"
        assert secure_origin.server_names == ["example.test"] * 2
        assert (":authority", "evil.test") in secure_origin.received[1]


async def test_server_name_that_was_captured(
    start_proxy: StartProxy, secure_origin: SecureOrigin
) -> None:
    """It can differ from the host, as with curl --connect-to."""
    async with start_proxy(ssl_insecure=True) as proxy:
        url = f"https://localhost:{secure_origin.port}/"
        sent = await proxy.call("send_request", url=url)
        flow = proxy.addon._storage.get(sent["flow_id"])
        assert flow is not None
        flow.server_conn.sni = "example.test"
        await proxy.call("modify_and_send", flow_id=flow.id)
        await proxy.call("replay_request", flow_id=flow.id)
        assert secure_origin.server_names == [
            "localhost",
            "example.test",
            "example.test",
        ]


async def test_upgrades_need_http1(
    start_proxy: StartProxy, secure_origin: SecureOrigin
) -> None:
    async with start_proxy(ssl_insecure=True) as proxy:
        result = await proxy.call(
            "send_request",
            url=f"https://127.0.0.1:{secure_origin.port}/",
            headers={"Connection": "Upgrade", "Upgrade": "websocket"},
        )
        assert result["response"]["http_version"] == "HTTP/1.1"
        assert ("Upgrade", "websocket") in secure_origin.received[0]


async def test_split_cookies_of_http2_stay_valid(
    proxy: Proxy, origin: Origin, secure_origin: SecureOrigin
) -> None:
    flow_id = await proxy.capture(origin.url())
    flow = proxy.addon._storage.get(flow_id)
    assert isinstance(flow, HTTPFlow)
    flow.request.http_version = "HTTP/2.0"
    flow.request.headers.set_all("cookie", ["a=1", "b=2"])

    shown = await proxy.call("get_flow_request", flow_id=flow_id)
    assert shown["headers"]["cookie"] == "a=1; b=2"
    await proxy.call("modify_and_send", flow_id=flow_id, headers={"X-A": "b"})
    assert origin.last.header("cookie") == ["a=1; b=2"]


_AS_HAR = {
    "Chrome": ("http/2.0", [":authority", ":method", ":path", ":scheme"]),
    "Safari": ("HTTP/2", [":method", ":scheme", ":authority", ":path"]),
    "Firefox": ("HTTP/2", ["Host", "Connection"]),
}


@pytest.mark.parametrize("tool", ["replay_request", "modify_and_send"])
@pytest.mark.parametrize("browser", _AS_HAR)
async def test_requests_from_a_har_file(
    start_proxy: StartProxy, secure_origin: SecureOrigin, tool: str, browser: str
) -> None:
    """Browsers write HTTP/2 in ways that mitmproxy takes for ordinary headers."""
    host = f"localhost:{secure_origin.port}"
    values = {
        ":authority": host,
        ":method": "POST",
        ":path": "/a?b=1",
        ":scheme": "https",
        "Host": host,
        "Connection": "keep-alive",
    }
    version, special = _AS_HAR[browser]
    headers = {**{name: values[name] for name in special}, "content-type": "text/plain"}
    entry = {
        "startedDateTime": "2026-01-01T00:00:00Z",
        "time": 1,
        "request": {
            "method": "POST",
            "url": f"https://{host}/a?b=1",
            "httpVersion": version,
            "headers": [{"name": n, "value": v} for n, v in headers.items()],
            "postData": {"mimeType": "text/plain", "text": "question"},
        },
        "response": {
            "status": 200,
            "httpVersion": version,
            "headers": [],
            "content": {},
        },
    }
    har = json.dumps({"log": {"entries": [entry]}}).encode()
    (flow,) = FlowReader(BytesIO(har)).stream()
    assert isinstance(flow, HTTPFlow)
    async with start_proxy(ssl_insecure=True) as proxy:
        await proxy.load(flow)
        result = await proxy.call(tool, flow_id=flow.id)
        assert result["status"] == "success"
        assert result["response"]["http_version"] == "HTTP/2.0"
        assert dict(secure_origin.received[0]) == {
            ":method": "POST",
            ":scheme": "https",
            ":path": "/a?b=1",
            ":authority": host,
            "content-type": "text/plain",
            "content-length": "8",
        }

        proxy.set(http2=False)
        result = await proxy.call("modify_and_send", flow_id=flow.id)
        assert result["response"]["http_version"] == "HTTP/1.1"
        assert ("Host", host) in secure_origin.received[1]
        assert not any(name.startswith(":") for name, _ in secure_origin.received[1])


# --- duplicate_flow ----------------------------------------------------------


async def test_duplicate(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = OK.replace(b"Content-Type", b"X-A: caf\xe9\r\nContent-Type")
    flow_id = await proxy.capture(origin.url())
    result = await proxy.call("duplicate_flow", flow_id=flow_id)
    assert result["flow"]["id"] == result["new_flow_id"] != flow_id
    copy = await proxy.call("get_flow_by_id", flow_id=result["new_flow_id"])
    assert copy["response"]["headers"]["X-A"] == "café"
    assert copy["response"]["body"] == "ok"
    assert len(origin.received) == 1
    assert len(await proxy.flows()) == 2

    # Replaying the original leaves the copy alone.
    origin.answers["/"] = OK.replace(b"200 OK", b"500 Oops")
    await proxy.call("replay_request", flow_id=flow_id)
    kept = await proxy.call("get_flow_response", flow_id=copy["id"])
    assert kept["status_code"] == 200


async def test_duplicate_of_a_paused_flow_is_not_paused(
    proxy: Proxy, origin: Origin
) -> None:
    await proxy.call("set_intercept_filter", filter="~q")
    client = asyncio.create_task(proxy.fetch(origin.url()))
    await until(lambda: proxy.addon._storage.paused())
    (paused,) = await proxy.flows()
    result = await proxy.call("duplicate_flow", flow_id=paused["id"])
    assert result["flow"]["state"] != "paused"
    assert (await proxy.call("get_intercepted_flows"))["count"] == 1
    await proxy.call("drop_flow", flow_id=paused["id"])
    client.cancel()


@pytest.mark.parametrize(
    "tool", ["replay_request", "modify_and_send", "duplicate_flow"]
)
async def test_unknown_flows(proxy: Proxy, tool: str) -> None:
    result = await proxy.refused(tool, flow_id="nope")
    assert "Flow not found: nope" in result["error"]
