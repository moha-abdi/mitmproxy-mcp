"""Finding text in captured traffic."""

import asyncio
import base64
import time

import pytest
from mitmproxy import http
from mitmproxy.test import tflow, tutils

from mitmproxy_mcp.privacy import RedactionEngine

from .conftest import StartProxy
from .support import Origin, Proxy, answer


@pytest.mark.parametrize(
    ("pattern", "place", "text"),
    [
        ("/API/.*id=7", "request", "/api/users?id=7"),
        ("^put$", "request", "PUT"),
        ("x-client: app", "request", "X-Client: app"),
        ("^404", "response", "404 Test"),
        ("^x-server: .*red", "response", "X-Server: blue red"),
        ("question", "request_body", "a question"),
        ("answer", "response_body", "an answer"),
    ],
)
async def test_places(
    proxy: Proxy, origin: Origin, pattern: str, place: str, text: str
) -> None:
    origin.answers["/api/users"] = answer(
        b"an answer", "X-Server: blue red", status=404
    )
    await proxy.fetch(origin.url("/other"))
    flow_id = await proxy.capture(
        origin.url("/api/users?id=7"),
        "PUT",
        content=b"a question",
        headers={"X-Client": "app"},
    )

    result = await proxy.call("search_flows", pattern=pattern, include_bodies=True)

    assert result["total"] == 1
    (flow,) = result["flows"]
    assert flow["id"] == flow_id
    assert flow["match"]["in"] == place
    assert text in flow["match"]["text"]

    result = await proxy.call("search_flows", pattern=pattern)
    if place.endswith("_body"):
        assert result["total"] == 0
        assert "include_bodies" in result["note"]
    else:
        assert result["total"] == 1
        assert "note" not in result


async def test_pages(proxy: Proxy, origin: Origin) -> None:
    for number in range(5):
        await proxy.fetch(origin.url(f"/{number}"))
    result = await proxy.call("search_flows", pattern="127", limit=2, offset=1)
    assert (result["total"], result["count"], result["offset"]) == (5, 2, 1)
    assert [flow["url"][-1] for flow in result["flows"]] == ["3", "2"]


async def test_match_in_a_long_body(proxy: Proxy, origin: Origin) -> None:
    text = "é " * 20_000 + "needle " + "é " * 20_000
    origin.answers["/"] = answer(text.encode(), "Content-Type: text/plain")
    flow_id = await proxy.capture(origin.url())

    result = await proxy.call("search_flows", pattern="needle", include_bodies=True)

    match = result["flows"][0]["match"]
    assert len(match["text"]) == 80 + len("needle") + 80
    # The offset can be used to read on from there.
    part = await proxy.call(
        "get_flow_response",
        flow_id=flow_id,
        body_offset=match["body_offset"],
        body_limit=6,
    )
    assert part["body"] == "needle"


async def test_match_in_binary_data(proxy: Proxy) -> None:
    data = b"\x0a\x0a\xffsome needle\x10\x96\x01"
    headers = http.Headers(content_type="application/x-protobuf")
    flow = tflow.tflow(resp=tutils.tresp(content=data, headers=headers))
    tcp = tflow.ttcpflow()
    tcp.messages[0].content = data
    await proxy.load(flow, tcp)

    result = await proxy.call("search_flows", pattern="needle", include_bodies=True)

    matches = {f["id"]: f["match"] for f in result["flows"]}
    assert matches[tcp.id]["in"] == "messages"
    # As text, this body is something else.
    assert matches[flow.id]["body_encoding"] == "base64"
    part = await proxy.call(
        "get_flow_response",
        flow_id=flow.id,
        body_offset=matches[flow.id]["body_offset"],
        body_limit=6,
        body_encoding="base64",
    )
    assert base64.b64decode(part["body"]) == b"needle"


async def test_long_match_is_cut(proxy: Proxy, origin: Origin) -> None:
    origin.answers["/"] = answer(b"x" * 100_000)
    await proxy.fetch(origin.url())
    result = await proxy.call("search_flows", pattern="x{9,}", include_bodies=True)
    assert len(result["flows"][0]["match"]["text"]) == 280


@pytest.mark.parametrize("tool", ["search_flows", "get_flows"])
async def test_copied_links(proxy: Proxy, origin: Origin, tool: str) -> None:
    """Models paste them as a pattern, where "?" has another meaning."""
    url = origin.url("/a?b=[1]")
    await proxy.fetch(url)
    await proxy.fetch(origin.url("/b"))
    argument = "pattern" if tool == "search_flows" else "url_pattern"
    result = await proxy.call(tool, **{argument: url})
    assert [flow["url"] for flow in result["flows"]] == [url]
    assert "exactly this text" in result["note"]
    result = await proxy.call(tool, **{argument: url + "+"})
    assert result["total"] == 0
    assert "exactly" not in result.get("note", "")


async def test_other_types_of_flows(proxy: Proxy) -> None:
    dns, tcp = tflow.tdnsflow(resp=True), tflow.ttcpflow()
    protobuf = tflow.tflow(resp=tutils.tresp(content=b"\x0a\x05needle\xff"))
    await proxy.load(dns, tcp, protobuf)

    async def search(pattern: str, include_bodies: bool = False) -> list[str]:
        result = await proxy.call(
            "search_flows", pattern=pattern, include_bodies=include_bodies
        )
        return [flow["id"] for flow in result["flows"]]

    assert await search("dns.google") == [dns.id]
    assert await search("8\\.8\\.4\\.4") == [dns.id]
    assert await search("192\\.168\\.0\\.1:22") == [tcp.id]
    assert await search("it's me") == []
    assert await search("it's me", include_bodies=True) == [tcp.id]
    assert await search("needle", include_bodies=True) == [protobuf.id]


@pytest.mark.parametrize("tool", ["search_flows", "get_flows"])
async def test_slow_pattern_does_not_stop_traffic(
    proxy: Proxy, origin: Origin, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    monkeypatch.setattr("mitmproxy_mcp.search.TIME_LIMIT", 2)
    for _ in range(3):
        await proxy.fetch(origin.url("/" + "a" * 5000 + "!"))
    argument = "pattern" if tool == "search_flows" else "url_pattern"
    searching = asyncio.create_task(proxy.call(tool, **{argument: "(a|aa)+$"}))
    await asyncio.sleep(0.1)

    await proxy.fetch(origin.url("/b"))
    assert not searching.done()

    result = await searching
    assert result["total"] == 0
    assert result["note"].startswith("Stopped after 2 seconds: only the newest 0 of")


async def test_slow_redaction(
    start_proxy: StartProxy, origin: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It can take seconds for one long body, and there can be 500 on a page."""

    def redact_slowly(self: RedactionEngine, text: str) -> str:
        if len(text) > 1000:
            time.sleep(0.4)
        return text

    monkeypatch.setattr("mitmproxy_mcp.search.TIME_LIMIT", 1)
    monkeypatch.setattr(RedactionEngine, "redact_string", redact_slowly)
    origin.answers["/"] = answer(b"needle" + b"." * 1000)
    async with start_proxy(mcp_redact=True) as proxy:
        for _ in range(8):
            await proxy.fetch(origin.url())
        result = await proxy.call("search_flows", pattern="needle", include_bodies=True)
    matches = [flow["match"] for flow in result["flows"]]
    assert len(matches) == 8
    assert matches[0]["text"].startswith("needle...")
    assert matches[-1] == {"in": "response_body"}
    assert "only shown for the first" in result["note"]
