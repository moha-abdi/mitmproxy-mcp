"""How clients reach the MCP server over HTTP."""

import asyncio
import contextlib
import json
import logging
import re
import socket
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp.client.sse import sse_client
from mcp.shared.exceptions import MCPError

from mitmproxy_mcp import __version__, registry

from .conftest import StartProxy
from .support import Exchange, Origin, Proxy, answer, free_port, never, until

Connect = Callable[[str], Client]

CLIENTS: dict[str, Connect] = {
    "current": lambda url: Client(f"{url}/mcp"),
    "older": lambda url: Client(f"{url}/mcp", mode="legacy"),
    "sse": lambda url: Client(sse_client(f"{url}/sse"), mode="legacy"),
    "sse, current": lambda url: Client(sse_client(f"{url}/sse")),
    "localhost": lambda url: Client(url.replace("127.0.0.1", "localhost") + "/mcp"),
}
every_client = pytest.mark.parametrize("connect", CLIENTS.values(), ids=CLIENTS)


@contextlib.asynccontextmanager
async def http(proxy: Proxy) -> AsyncIterator[httpx2.AsyncClient]:
    async with httpx2.AsyncClient(
        base_url=proxy.mcp, trust_env=False, timeout=30
    ) as client:
        yield client


async def count(client: Client) -> int:
    result = await client.call_tool("get_flow_count", {})
    assert result.content[0].type == "text"
    return int(json.loads(result.content[0].text)["count"])


@every_client
async def test_clients(proxy: Proxy, origin: Origin, connect: Connect) -> None:
    await proxy.fetch(origin.url())
    async with connect(proxy.mcp) as client:
        tools = (await client.list_tools()).tools
        assert {"get_flows", "send_request", "set_intercept_filter"} <= {
            tool.name for tool in tools
        }
        assert await count(client) == 1


async def test_many_clients_at_once(proxy: Proxy, origin: Origin) -> None:
    await proxy.fetch(origin.url())
    everyone = asyncio.Barrier(3 * len(CLIENTS))

    async def use(connect: Connect) -> int:
        async with connect(proxy.mcp) as client:
            await everyone.wait()  # All are connected now.
            return await count(client)

    async with asyncio.timeout(20):
        counts = await asyncio.gather(*(use(c) for c in 3 * [*CLIENTS.values()]))
    assert counts == [1] * 3 * len(CLIENTS)


@pytest.mark.parametrize("version", ["2024-11-05", "2025-03-26", "2025-06-18"])
async def test_older_protocol_versions(proxy: Proxy, version: str) -> None:
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }
    accept = {"Accept": "application/json, text/event-stream"}
    async with http(proxy) as client:
        response = await client.post("/mcp", json=message, headers=accept)
    (answer,) = re.findall(r"^data: (.*)$", response.text, re.MULTILINE)
    result = json.loads(answer)["result"]
    assert result["protocolVersion"] == version
    assert result["serverInfo"]["name"] == "mitmproxy-mcp"
    assert result["serverInfo"]["version"] == __version__
    assert "get_flows" in result["instructions"]


@pytest.mark.parametrize("name", ["current", "sse"])
async def test_client_gives_up(proxy: Proxy, origin: Origin, name: str) -> None:
    """When the user stops the agent, the request that it was sending ends too."""
    hung_up = asyncio.Event()

    async def hold(exchange: Exchange) -> None:
        with contextlib.suppress(ConnectionError):
            await exchange.reader.read()
        hung_up.set()

    origin.answers["/"] = hold
    async with CLIENTS[name](proxy.mcp) as client:
        arguments = {"url": origin.url()}
        call = asyncio.create_task(client.call_tool("send_request", arguments))
        await until(lambda: origin.received)
        call.cancel()
        async with asyncio.timeout(20):
            await hung_up.wait()
    (flow,) = await proxy.flows()
    assert flow["state"] == "failed"
    assert flow["error"] == "The tool call was cancelled."


@pytest.mark.parametrize("name", ["current", "older", "sse"])
async def test_large_call(proxy: Proxy, origin: Origin, name: str) -> None:
    body = "x" * 5 * 1024 * 1024
    async with CLIENTS[name](proxy.mcp) as client:
        arguments = {"url": origin.url(), "method": "POST", "body": body}
        assert not (await client.call_tool("send_request", arguments)).is_error
    assert origin.last.body == body.encode()


async def test_health(proxy: Proxy) -> None:
    async with http(proxy) as client:
        health = (await client.get("/health")).json()
    (instance,) = registry.read_all()
    assert health["id"] == instance.id
    assert health["server"] == "mitmproxy-mcp"
    address = proxy.address.removeprefix("http://")
    assert health["proxy"] == [{"mode": "regular", "listen": [address]}]


# --- Who may use it ----------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/mcp"),
        ("GET", "/sse"),
        ("POST", "/messages/?session_id=" + "0" * 32),
        ("GET", "/health"),
    ],
)
@pytest.mark.parametrize(
    ("header", "status"),
    [
        ({"Host": "example.test"}, 421),
        ({"Host": "127.0.0.1.example.test:9011"}, 421),
        ({"Origin": "https://example.test"}, 403),
        ({"Origin": "null"}, 403),
    ],
)
async def test_websites_are_refused(
    proxy: Proxy, method: str, path: str, header: dict[str, str], status: int
) -> None:
    async with http(proxy) as client:
        headers = {"Content-Type": "application/json", **header}
        response = await client.request(method, path, headers=headers, content="{}")
        assert response.status_code == status


async def test_only_this_machine_can_connect(proxy: Proxy) -> None:
    assert proxy.addon._endpoint is not None
    addresses = {s.getsockname()[0] for s in proxy.addon._endpoint._sockets}
    assert addresses <= {"127.0.0.1", "::1"}


async def test_not_through_the_proxy(proxy: Proxy, origin: Origin) -> None:
    """The proxy may be open to the network. What it captured is not."""
    response = await proxy.fetch(f"{proxy.mcp}/health")
    assert response.status_code == 403
    assert "NO_PROXY" in response.text

    async with http(proxy) as client:
        assert (await client.get("/health")).status_code == 200
    # Other requests through the proxy don't stand in the way.
    await proxy.fetch(origin.url())
    async with CLIENTS["current"](proxy.mcp) as mcp_client:
        assert await count(mcp_client) == 2
    assert proxy.addon._endpoint is not None
    await until(lambda: not proxy.addon._endpoint._proxied)  # type: ignore[union-attr]


# --- Ports -------------------------------------------------------------------


async def test_other_program_on_ipv6(start_proxy: StartProxy) -> None:
    """Clients that try ::1 first would reach the other program."""
    try:
        other = socket.create_server(("::1", 0), family=socket.AF_INET6)
    except OSError:
        pytest.skip("no IPv6")
    with other:
        port = other.getsockname()[1]
        async with start_proxy(mcp_port=port) as proxy:
            assert not proxy.mcp.endswith(f":{port}")


async def test_no_port_at_all(
    start_proxy: StartProxy, origin: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(port: int) -> None:
        raise OSError("no")

    monkeypatch.setattr("mitmproxy_mcp.transport.open_port", fail)
    async with start_proxy() as proxy:
        assert (await proxy.fetch(origin.url())).text == "ok"
        assert registry.read_all() == []


async def test_change_the_port(proxy: Proxy, origin: Origin) -> None:
    await proxy.fetch(origin.url())
    old, port = proxy.mcp, free_port()
    proxy.set(mcp_port=port)
    assert proxy.mcp == f"http://127.0.0.1:{port}"
    assert [i.port for i in registry.read_all()] == [port]
    async with CLIENTS["current"](proxy.mcp) as client:
        assert await count(client) == 1
    async with httpx2.AsyncClient(trust_env=False) as plain:
        with pytest.raises(httpx2.ConnectError):
            await plain.get(f"{old}/health")


@pytest.mark.parametrize("name", ["current", "older"])
async def test_clients_survive_a_restart(proxy: Proxy, name: str) -> None:
    async with CLIENTS[name](proxy.mcp) as client:
        assert await count(client) == 0
        port = int(proxy.mcp.rpartition(":")[2])
        proxy.set(mcp_port=0)
        proxy.set(mcp_port=port)
        assert proxy.mcp.endswith(f":{port}")
        assert await count(client) == 0


# --- Living inside mitmproxy -------------------------------------------------


@pytest.mark.parametrize("steps", range(6))
async def test_stopping_during_the_start(proxy: Proxy, steps: int) -> None:
    for _ in range(3):
        proxy.set(mcp_port=free_port())
        for _ in range(steps):
            await asyncio.sleep(0)
    async with CLIENTS["current"](proxy.mcp) as client:
        assert await count(client) == 0


async def test_stopping_with_connected_clients(start_proxy: StartProxy) -> None:
    async with contextlib.AsyncExitStack() as stack:
        async with start_proxy() as proxy:
            url = proxy.mcp
            client = await stack.enter_async_context(http(proxy))
            stream = await stack.enter_async_context(client.stream("GET", "/sse"))
            lines = stream.aiter_lines()
            assert await anext(lines) == "event: endpoint"
            started = time.monotonic()
        assert time.monotonic() - started < 20
        # The client is told, so it can connect again.
        async with asyncio.timeout(20):
            assert [line[:6] async for line in lines] == ["data: ", ""]
        async with httpx2.AsyncClient(trust_env=False) as client:
            with pytest.raises(httpx2.ConnectError):
                await client.get(f"{url}/health")


@pytest.mark.parametrize("name", ["current", "older", "sse"])
async def test_stopping_during_a_call(proxy: Proxy, origin: Origin, name: str) -> None:
    """Neither the client waits for nothing, nor does the user see errors."""
    origin.answers["/"] = never
    async with CLIENTS[name](proxy.mcp) as client:
        arguments = {"url": origin.url()}
        call = asyncio.create_task(client.call_tool("send_request", arguments))
        await until(lambda: origin.received)
        proxy.set(mcp_port=free_port())
        async with asyncio.timeout(20):
            with pytest.raises(MCPError):
                await call
    (flow,) = await proxy.flows()
    assert flow["error"] == "The tool call was cancelled."


async def test_clients_that_vanish(proxy: Proxy) -> None:
    for _ in range(3):
        host, port = proxy.mcp.removeprefix("http://").split(":")
        reader, writer = await asyncio.open_connection(host, int(port))
        writer.write(b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await reader.readuntil(b"session_id=")
        writer.transport.abort()
    assert proxy.addon._endpoint is not None
    await until(lambda: not proxy.addon._endpoint._requests)  # type: ignore[union-attr]
    async with CLIENTS["sse"](proxy.mcp) as client:
        assert await count(client) == 0


@every_client
async def test_results_stay_out_of_the_event_log(
    proxy: Proxy, origin: Origin, connect: Connect, caplog: pytest.LogCaptureFixture
) -> None:
    """mitmproxy keeps every log entry in memory, also those it doesn't show."""
    logging.getLogger().setLevel(logging.DEBUG)
    origin.answers["/"] = answer(b"needle " * 10_000, "Content-Type: text/plain")
    flow_id = await proxy.capture(origin.url())
    caplog.clear()
    async with connect(proxy.mcp) as client:
        arguments: dict[str, Any] = {"flow_id": flow_id, "body_limit": 100_000}
        result = await client.call_tool("get_flow_response", arguments)
    assert len(result.content[0].text) > 70_000  # type: ignore[union-attr]
    # The client runs in this process as well, but these are its own loggers.
    logged = [r.getMessage() for r in caplog.records if "client" not in r.name]
    assert not any("needle" in message for message in logged)
    assert sum(map(len, logged)) < 5_000
