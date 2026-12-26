"""With mcp_redact on, no tool may give away a secret from captured traffic."""

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import exceptions, tcp
from mitmproxy.test import tflow

from .conftest import StartProxy
from .support import (
    Origin,
    Proxy,
    answer,
    read_websocket_frame,
    websocket_echo,
    websocket_frame,
)

SECRET = "hunter2hunter2"
LOGIN = json.dumps(
    {
        "user": "bob",
        "access_token": SECRET,
        "headers": [["Authorization", f"Bearer {SECRET}"]],
        "log": f"GET / HTTP/1.1\r\ncookie: a={SECRET}; b={SECRET}",
        "message": f"tried password={SECRET}",
    }
)


async def capture_secrets(proxy: Proxy, origin: Origin) -> dict[str, str]:
    """Send secrets in all the usual places. Returns the IDs of the flows."""
    origin.answers["/login"] = answer(
        LOGIN.encode(),
        "Content-Type: application/json",
        f"Set-Cookie: sid={SECRET}; Path=/",
        f"Location: https://example.test/cb?code={SECRET}&page=2",
    )
    origin.answers["/binary"] = answer(
        bytes(range(128, 256)) + f"password={SECRET}\0".encode(),
        "Content-Type: image/png",
    )
    origin.answers["/ws"] = websocket_echo
    login = await proxy.capture(
        origin.url(f"/login?token={SECRET}&page=2"),
        "POST",
        json={"user": "bob", "password": SECRET},
        headers={"Authorization": f"Bearer {SECRET}", "Cookie": f"a={SECRET}"},
    )
    binary = await proxy.capture(origin.url("/binary"))
    async with proxy.websocket(origin.url("/ws")) as (reader, writer):
        writer.write(websocket_frame(f'{{"token": "{SECRET}"}}'.encode(), masked=True))
        await read_websocket_frame(reader)
    websocket = (await proxy.flows())[0]["id"]
    other = tflow.ttcpflow()
    other.messages[0].content = f"password={SECRET}".encode()
    await proxy.load(other)
    return {"login": login, "binary": binary, "websocket": websocket, "tcp": other.id}


def calls(ids: dict[str, str]) -> list[tuple[str, dict[str, Any]]]:
    """Every way to read traffic. Only those that would show the secret."""
    return [
        ("get_flows", {}),
        ("get_flows", {"url_pattern": SECRET}),
        ("get_flow_by_id", {"flow_id": ids["login"]}),
        ("get_flow_request", {"flow_id": ids["login"]}),
        ("get_flow_response", {"flow_id": ids["login"]}),
        ("get_flow_messages", {"flow_id": ids["websocket"]}),
        ("get_flow_messages", {"flow_id": ids["tcp"]}),
        ("search_flows", {"pattern": "page=2"}),
        ("search_flows", {"pattern": "access_token", "include_bodies": True}),
        ("export_flows", {"flow_ids": [ids["login"]]}),
        ("modify_and_send", {"flow_id": ids["login"], "headers": {"X-A": "1"}}),
        ("replay_request", {"flow_id": ids["login"]}),
    ]


async def test_every_tool(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy() as proxy:
        ids = await capture_secrets(proxy, origin)

        for tool, arguments in calls(ids):
            text, is_error = await proxy.raw_call(tool, **arguments)
            assert not is_error, text
            assert SECRET in text, f"{tool} is no test for redaction"

        proxy.set(mcp_redact=True)
        for tool, arguments in calls(ids):
            text, is_error = await proxy.raw_call(tool, **arguments)
            assert not is_error, text
            assert SECRET not in text.replace(str(arguments), ""), tool
            assert "bob" in text or "[REDACTED" in text, tool

        # What was sent again had the real values, or it would not have worked.
        assert origin.last.header("Authorization") == [f"Bearer {SECRET}"]


async def test_paused_flows(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy(mcp_redact=True) as proxy:
        await proxy.call("set_intercept_filter", filter="~q")
        client = asyncio.create_task(proxy.fetch(origin.url(f"/?token={SECRET}")))
        (flow,) = await proxy.paused()
        assert flow["url"] == origin.url("/?token=[REDACTED]")
        await proxy.call("resume_flow", flow_id=flow["id"])
        await client
        assert origin.last.path == f"/?token={SECRET}"


async def test_binary_bodies(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy(mcp_redact=True) as proxy:
        ids = await capture_secrets(proxy, origin)
        response = await proxy.call(
            "get_flow_response", flow_id=ids["binary"], body_encoding="base64"
        )
        assert SECRET.encode() not in base64.b64decode(response["body"])
        har = await proxy.call("export_flows", flow_ids=[ids["binary"]])
        content = har["log"]["entries"][0]["response"]["content"]
        assert content["encoding"] == "base64"
        assert SECRET.encode() not in base64.b64decode(content["text"])


async def test_binary_data_stays_intact(
    start_proxy: StartProxy, origin: Origin
) -> None:
    """Some bytes in it look like a password, and so does the end in base64."""
    data = bytes(range(128, 256)) + b"\0\xffpw=ab\xff\0 pin=\0\0\0\0\xff\xa7"
    assert base64.b64encode(data).endswith(b"/pw==")
    origin.answers["/"] = answer(data, "Content-Type: image/png")
    async with start_proxy(mcp_redact=True) as proxy:
        for kind in ("image/png", "text/plain; charset=utf-8"):
            headers = {"Content-Type": kind}
            await proxy.fetch(origin.url(), "POST", content=data, headers=headers)
        for flow in await proxy.flows():
            for tool in ("get_flow_request", "get_flow_response"):
                result = await proxy.call(
                    tool, flow_id=flow["id"], body_encoding="base64"
                )
                assert base64.b64decode(result["body"]) == data

        result = await proxy.call("export_flows", to_file=True)
        image, text = json.loads(Path(result["path"]).read_text())["log"]["entries"]
        assert image["request"]["postData"]["text"].encode("latin-1") == data
        sent = text["request"]["postData"]["text"]
        assert sent.encode("utf-8", "surrogateescape") == data
        assert base64.b64decode(image["response"]["content"]["text"]) == data


async def test_exported_file(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy(mcp_redact=True) as proxy:
        await capture_secrets(proxy, origin)
        result = await proxy.call("export_flows", to_file=True)
        text = Path(result["path"]).read_text()
        assert result["entries"] == 3
        assert SECRET not in text
        assert "[REDACTED]" in text


async def test_secret_is_hidden_when_only_a_part_is_read(
    start_proxy: StartProxy, origin: Origin
) -> None:
    """The name in front of the secret is not in the part."""
    async with start_proxy(mcp_redact=True) as proxy:
        ids = await capture_secrets(proxy, origin)
        for offset in range(0, len(LOGIN), 5):
            text, _ = await proxy.raw_call(
                "get_flow_response",
                flow_id=ids["login"],
                body_offset=offset,
                body_limit=20,
            )
            assert not any(SECRET[i : i + 6] in text for i in range(8)), offset
        for pattern in (SECRET[:6], SECRET[4:]):
            result = await proxy.call(
                "search_flows", pattern=pattern, include_bodies=True
            )
            assert SECRET[4:] not in json.dumps(result["flows"])


async def test_match_in_a_secret(start_proxy: StartProxy, origin: Origin) -> None:
    async with start_proxy(mcp_redact=True) as proxy:
        await proxy.fetch(origin.url(f"/?token={SECRET}"))
        result = await proxy.call("search_flows", pattern=SECRET[3:9])
        (flow,) = result["flows"]
        assert flow["match"].keys() == {"in", "note"}
        assert "redaction hides" in flow["match"]["note"]


async def test_messages_that_are_cut(start_proxy: StartProxy) -> None:
    """The part that isn't shown can have what makes the secret recognizable."""
    link = f"https://bob:{SECRET}@example.test/"
    nested = json.dumps({"token": SECRET, "more": "." * 20_000})
    flow = tflow.ttcpflow()
    contents = (link, json.dumps({"data": nested}), f"\x01\x02{link}")
    flow.messages = [tcp.TCPMessage(True, text.encode()) for text in contents]
    async with start_proxy(mcp_redact=True) as proxy:
        await proxy.load(flow)
        for limit in range(5, 60):
            text, _ = await proxy.raw_call(
                "get_flow_messages", flow_id=flow.id, message_limit=limit
            )
            assert SECRET[:6] not in text, limit


async def test_custom_patterns(start_proxy: StartProxy, origin: Origin) -> None:
    patterns = json.dumps([r"ACME-\d+"])
    async with start_proxy(mcp_redact=True, mcp_redact_patterns=patterns) as proxy:
        await proxy.fetch(origin.url("/ACME-123"))
        (flow,) = await proxy.flows()
        assert flow["url"] == origin.url("/[REDACTED]")


@pytest.mark.parametrize(
    ("patterns", "problem"),
    [
        ("[", "not valid JSON"),
        ('"secret"', "must be a JSON array of strings"),
        ("[1]", "must be a JSON array of strings"),
        ('["("]', "invalid regex '\\('"),
    ],
)
async def test_invalid_custom_patterns(
    start_proxy: StartProxy, origin: Origin, patterns: str, problem: str
) -> None:
    """A typo must not leave redaction off without anybody noticing."""
    async with start_proxy() as proxy:
        with pytest.raises(exceptions.OptionsError, match=problem):
            proxy.set(mcp_redact_patterns=patterns, mcp_redact=True)
        assert proxy.master.options.mcp_redact is False

        proxy.set(mcp_redact=True)
        with pytest.raises(exceptions.OptionsError, match=problem):
            proxy.set(mcp_redact_patterns=patterns)
        await proxy.fetch(origin.url(f"/?token={SECRET}"))
        text, _ = await proxy.raw_call("get_flows")
        assert SECRET not in text


async def test_errors(start_proxy: StartProxy) -> None:
    async with start_proxy(mcp_redact=True) as proxy:
        text, is_error = await proxy.raw_call(
            "send_request", url=f"http://127.0.0.1:1/?token={SECRET}"
        )
        assert is_error or json.loads(text)["status"] == "error"
        assert SECRET not in text
