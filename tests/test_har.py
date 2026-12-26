"""Exports have to be complete, and readable by other programs."""

import base64
import gzip
import io
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import http
from mitmproxy.http import HTTPFlow
from mitmproxy.io import FlowReader
from mitmproxy.test import tflow, tutils

from .support import Origin, Proxy, answer

BINARY = bytes(range(256))


async def export(proxy: Proxy, **arguments: Any) -> list[HTTPFlow]:
    """Export to a file, and read that with mitmproxy."""
    result = await proxy.call("export_flows", to_file=True, **arguments)
    data = Path(result["path"]).read_bytes()
    assert result["size"] == len(data)
    flows = list(FlowReader(io.BytesIO(data)).stream())
    assert result["entries"] == len(flows)
    assert all(isinstance(flow, HTTPFlow) for flow in flows)
    return flows  # type: ignore[return-value]


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "QUERY"])
@pytest.mark.parametrize("body", [b"a=1&a=2&b=%20", "é".encode(), BINARY])
async def test_round_trip(
    proxy: Proxy, origin: Origin, method: str, body: bytes
) -> None:
    origin.answers["/a"] = answer(
        gzip.compress(body),
        "Content-Encoding: gzip",
        "Content-Type: application/octet-stream",
        "Set-Cookie: a=1; Path=/",
        "Set-Cookie: b=2; Path=/",
        status=201,
    )
    url = origin.url("/a?q=1&q=2&r=%2F")
    await proxy.fetch(
        url, method, content=body, headers={"Cookie": "c=3; d=4", "X-A": "1"}
    )

    (flow,) = await export(proxy)

    assert (flow.request.method, flow.request.url) == (method, url)
    assert flow.request.content == body
    assert flow.request.headers["X-A"] == "1"
    assert flow.request.headers["Cookie"] == "c=3; d=4"
    assert flow.response is not None
    assert flow.response.status_code == 201
    assert flow.response.get_content(strict=False) == body
    assert flow.response.headers.get_all("Set-Cookie") == [
        "a=1; Path=/",
        "b=2; Path=/",
    ]


@pytest.mark.parametrize(
    ("content_type", "body", "text"),
    [
        # These start like text.
        ("application/pdf", b"%PDF-1.7\n" + b"1 0 obj\n" * 20 + BINARY, None),
        ("application/x-sh", b"#!/bin/sh\n" * 20 + BINARY, None),
        ("application/json", '{"a": "é"}'.encode(), '{"a": "é"}'),
        ("text/plain; charset=iso-8859-1", b"caf\xe9", "café"),
        # Text without a charset
        ("text/event-stream", "data: 你好 é\n\n".encode(), "data: 你好 é\n\n"),
        ("text/plain", "é".encode(), None),
    ],
)
async def test_other_programs_can_read_it(
    proxy: Proxy, content_type: str, body: bytes, text: str | None
) -> None:
    headers = http.Headers(content_type=content_type)
    flow = tflow.tflow(resp=tutils.tresp(content=body, headers=headers))
    await proxy.load(flow)

    (entry,) = (await proxy.call("export_flows"))["log"]["entries"]
    content = entry["response"]["content"]
    if text is None:
        assert content["encoding"] == "base64"
        assert base64.b64decode(content["text"]) == body
    else:
        assert "encoding" not in content
        assert content["text"] == text

    (loaded,) = await export(proxy)
    assert loaded.response is not None
    assert loaded.response.content == body


async def test_host_of_http2_requests(proxy: Proxy) -> None:
    """Without it, the request can't be sent again after it was loaded."""
    request = tutils.treq(
        http_version=b"HTTP/2.0", authority=b"example.test", headers=http.Headers()
    )
    await proxy.load(tflow.tflow(req=request, resp=True))
    (flow,) = await export(proxy)
    assert flow.request.headers["Host"] == "example.test"


async def test_small_exports_are_returned(proxy: Proxy, origin: Origin) -> None:
    ids = [await proxy.capture(origin.url(path)) for path in ("/a", "/b", "/c")]

    log = (await proxy.call("export_flows"))["log"]
    assert log["version"] == "1.2"
    assert log["creator"]["name"] == "mitmproxy-mcp"
    # HAR files are in the order of time.
    assert [e["request"]["url"][-1] for e in log["entries"]] == ["a", "b", "c"]

    log = (await proxy.call("export_flows", flow_ids=[ids[2], ids[0]]))["log"]
    assert [e["request"]["url"][-1] for e in log["entries"]] == ["c", "a"]


async def test_large_exports_are_saved(
    proxy: Proxy, origin: Origin, tmp_path: Path
) -> None:
    origin.answers["/"] = answer(b"x" * 60_000, "Content-Type: text/plain")
    await proxy.fetch(origin.url())
    result = await proxy.call("export_flows")
    path = Path(result["path"])
    assert path.parent == tmp_path
    assert result["entries"] == 1
    assert result["size"] == path.stat().st_size > 60_000
    # There are passwords in it.
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


async def test_size_of_exports_that_are_returned(proxy: Proxy, origin: Origin) -> None:
    """Models get every value in a line of its own, which takes more room."""
    flow_id = await proxy.capture(origin.url())
    sizes = []
    for count in (10, 40):
        text, _ = await proxy.raw_call("export_flows", flow_ids=[flow_id] * count)
        sizes.append(len(text))
    assert 10_000 < sizes[0] < 50_000
    result = json.loads(text)
    assert result["entries"] == 40
    assert result["size"] < 50_000


async def test_compression_that_mitmproxy_does_not_know(
    proxy: Proxy, origin: Origin
) -> None:
    """It can't load a response with such a header."""
    body = gzip.compress(b"hello")
    origin.answers["/"] = answer(body, "Content-Encoding: x-gzip")
    await proxy.fetch(origin.url())
    (flow,) = await export(proxy)
    assert flow.response is not None
    assert flow.response.content == body


async def test_empty_export(proxy: Proxy) -> None:
    await proxy.load(tflow.ttcpflow())
    assert (await proxy.call("export_flows"))["log"]["entries"] == []


async def test_failed_flows_and_strange_ones(proxy: Proxy) -> None:
    failed = tflow.tflow(err=True)
    strange = tflow.tflow(resp=tutils.tresp())
    assert strange.response is not None
    strange.response.headers["Content-Encoding"] = "rot13"
    header = tflow.tflow(resp=tutils.tresp())
    header.request.headers["X-Name"] = "caf\udce9"
    await proxy.load(failed, strange, header)

    result = await proxy.call("export_flows")

    # One flow that can't be exported doesn't stop the others.
    assert len(result["log"]["entries"]) == 2
    assert result["failed_flow_ids"] == [strange.id]
    (first, *_) = await export(proxy)
    assert first.request.url == failed.request.url


async def test_other_types_of_flows(proxy: Proxy) -> None:
    flow = tflow.tdnsflow()
    await proxy.load(flow)
    result = await proxy.refused("export_flows", flow_ids=[flow.id])
    assert result["error"] == f"Not an HTTP flow but DNS: {flow.id}"
