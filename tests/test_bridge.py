"""`mitmproxy-mcp connect`: what MCP clients run."""

import asyncio
import json
import os
import signal
import subprocess
import sys
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from mitmproxy_mcp import bridge, registry
from mitmproxy_mcp.bridge import Bridge, Found
from mitmproxy_mcp.registry import Instance
from mitmproxy_mcp.server import ToolError

from .conftest import StartProxy
from .support import Mitmdump, Origin, Proxy, answer, free_port, never, until

# Without the usual port, where the user's own mitmproxy may be.
CONNECT = (
    "import sys\n"
    "from mitmproxy_mcp import bridge, __main__\n"
    "bridge.DEFAULT_PORT = 1\n"
    "__main__.main(['connect', *sys.argv[1:]])"
)


def client(*arguments: str, **options: Any) -> Client:
    """An MCP client that runs the bridge."""
    command = ["-c", CONNECT, *arguments]
    parameters = StdioServerParameters(
        command=sys.executable, args=command, env=dict(os.environ)
    )
    return Client(parameters, **options)


async def call(client: Client | Bridge, tool: str, **arguments: Any) -> Any:
    result = await client.call_tool(tool, arguments)
    assert result.content[0].type == "text"
    return json.loads(result.content[0].text)


# --- As a process ------------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_mitmproxy_comes_and_goes(
    mitmdump: Mitmdump, origin: Origin, mode: Any
) -> None:
    """The client never has to start its server again."""
    async with asyncio.timeout(120), client(mode=mode) as mcp:
        tools = {tool.name for tool in (await mcp.list_tools()).tools}
        assert {"get_flows", "list_instances", "select_instance"} <= tools
        result = await call(mcp, "get_flows")
        assert "mitmproxy is not running" in result["error"]
        assert (await call(mcp, "list_instances"))["instances"] == []

        mitmdump.start()
        first = await mitmdump.instance()
        status = await call(mcp, "get_status")
        assert status["flow_count"] == 0
        (instance,) = (await call(mcp, "list_instances"))["instances"]
        assert instance["mcp_port"] == first.port

        await mitmdump.stop()
        assert "error" in await call(mcp, "get_status")

        # It comes back on other ports, with traffic.
        mitmdump.start()
        assert (await mitmdump.instance()).port != first.port
        (server,) = (await call(mcp, "get_status"))["servers"]
        proxy = f"http://{server['listen'][0]}"
        async with httpx2.AsyncClient(proxy=proxy, trust_env=False) as app:
            await app.get(origin.url("/x"))
        (flow,) = (await call(mcp, "get_flows"))["flows"]
        assert flow["url"] == origin.url("/x")

        # A crash leaves its record behind.
        mitmdump.kill()
        assert "mitmproxy is not running" in (await call(mcp, "get_flows"))["error"]


async def test_many_places_at_once(proxy: Proxy, origin: Origin) -> None:
    await proxy.fetch(origin.url())
    everyone = asyncio.Barrier(6)

    async def use() -> int:
        async with client() as mcp:
            await everyone.wait()  # All are connected now.
            return int((await call(mcp, "get_flow_count"))["count"])

    async with asyncio.timeout(120):
        assert await asyncio.gather(*(use() for _ in range(6))) == [1] * 6


async def test_client_that_does_not_wait() -> None:
    """opencode asks for the server's version first. If there is no answer within
    5 seconds, it goes on with `initialize` on the same pipe. Starting can take
    longer than that, and then all of it is there at once."""
    about = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "opencode", "version": "2"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    messages: list[dict[str, Any]] = [
        {"id": 0, "method": "server/discover", "params": {"_meta": about}},
        {"method": "notifications/cancelled", "params": {"requestId": 0}},
        {
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "opencode", "version": "2"},
            },
        },
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
    ]
    process = await asyncio.create_subprocess_exec(
        *(sys.executable, "-c", CONNECT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert process.stdin and process.stdout
    for message in messages:
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
    answers = {}
    async with asyncio.timeout(60):
        while 2 not in answers:
            line = json.loads(await process.stdout.readline())
            answers[line["id"]] = line
        process.stdin.close()
        assert await process.wait() == 0
    assert answers[1]["result"]["protocolVersion"] == "2025-11-25"
    assert len(answers[2]["result"]["tools"]) > 20


def test_client_that_quits_before_its_answer() -> None:
    command = [sys.executable, "-c", CONNECT]
    pipe = subprocess.PIPE
    with subprocess.Popen(command, stdin=pipe, stdout=pipe, stderr=pipe) as process:
        assert process.stdin and process.stdout and process.stderr
        process.stdout.close()
        process.stdin.write(
            b'{"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}\n'
        )
        process.stdin.flush()
        assert process.wait(60) == 0
        assert process.stderr.read() == b""


def test_starts_without_mitmproxy_itself() -> None:
    """Importing it takes longer than anything else here, and every client waits."""
    code = "import sys, mitmproxy_mcp.bridge; print('mitmproxy' in sys.modules)"
    output = subprocess.check_output([sys.executable, "-c", code], text=True)
    assert output.strip() == "False"


async def test_interrupt() -> None:
    # Shells turn Ctrl+C off for what they run with &, such as this test.
    listen = "import signal; signal.signal(signal.SIGINT, signal.default_int_handler)\n"
    process = await asyncio.create_subprocess_exec(
        *(sys.executable, "-c", listen + CONNECT),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdin and process.stdout and process.stderr
    message = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}
    process.stdin.write(json.dumps(message).encode() + b"\n")
    async with asyncio.timeout(60):
        await process.stdout.readline()
        process.send_signal(signal.SIGINT)
        assert await process.wait() == 0
    assert b"Traceback" not in await process.stderr.read()


# --- Forwarding --------------------------------------------------------------


async def test_results_are_passed_on(proxy: Proxy, origin: Origin) -> None:
    flow_id = await proxy.capture(origin.url("/é"))
    for tool, arguments in (
        ("get_flow_by_id", {"flow_id": flow_id}),
        ("get_flow_by_id", {"flow_id": "nope"}),
        ("get_flows", {"limit": 0}),
    ):
        direct = await proxy.raw_call(tool, **arguments)
        result = await Bridge().call_tool(tool, arguments)
        assert result.content[0].type == "text"
        assert (result.content[0].text, bool(result.is_error)) == direct


@pytest.mark.parametrize("how", ["quits", "crashes"])
async def test_mitmproxy_ends_during_a_call(
    mitmdump: Mitmdump, origin: Origin, how: str
) -> None:
    origin.answers["/"] = never
    mitmdump.start()
    await mitmdump.instance()
    async with asyncio.timeout(60), client() as mcp:
        calling = asyncio.create_task(call(mcp, "send_request", url=origin.url()))
        await until(lambda: origin.received)
        if how == "quits":
            assert await mitmdump.stop() == 0
        else:
            mitmdump.kill()
        assert (await calling)["error"] == (
            "mitmproxy was stopped or restarted before it answered. "
            "send_request may or may not have been carried out."
        )
        assert "not running" in (await call(mcp, "get_flows"))["error"]
    assert "Traceback" not in mitmdump.log


async def test_client_gives_up(proxy: Proxy, origin: Origin) -> None:
    """Such as with Esc in opencode, while a server takes long to answer."""
    origin.answers["/"] = never
    async with asyncio.timeout(60), client() as mcp:
        calling = asyncio.create_task(call(mcp, "send_request", url=origin.url()))
        await until(lambda: origin.received)
        calling.cancel()
        (flow,) = proxy.addon._storage.all()
        await until(lambda: flow.error)
        assert (await call(mcp, "get_flow_count"))["count"] == 1
    assert flow.error and flow.error.msg == "The tool call was cancelled."


async def test_mitmproxy_takes_too_long(
    proxy: Proxy, origin: Origin, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bridge, "CALL_TIMEOUT", 0.3)
    origin.answers["/"] = never
    with pytest.raises(ToolError, match="did not answer within 0 seconds"):
        await Bridge().call_tool("send_request", {"url": origin.url()})


async def test_frozen_mitmproxy(
    mitmdump: Mitmdump, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl+Z in the console, for example. Its port still accepts connections."""
    process = mitmdump.start()
    instance = await mitmdump.instance()
    process.send_signal(signal.SIGSTOP)
    with monkeypatch.context() as patch:
        patch.setattr(bridge, "HEALTH_TIMEOUT", 0.5)
        with pytest.raises(ToolError, match=f"pid {process.pid}.* did not answer"):
            await Bridge().call_tool("get_flows", {})
        result = await call(Bridge(), "list_instances")
    assert result["instances"][0]["status"] == "not responding"
    # It is not forgotten, because it can go on at any time.
    process.send_signal(signal.SIGCONT)
    await until(lambda: registry.read_all() == [instance])
    assert "flow_count" in await call(Bridge(), "get_status")


async def test_mitmproxy_that_makes_no_sense(origin: Origin) -> None:
    """The model gets to see what went wrong, not only that something did."""
    broken = Instance("a", origin.port, 1, "mitmweb", "/", 1.0, "9")
    registry.add(broken)
    health = json.dumps({"server": "mitmproxy-mcp", **broken.to_dict()}).encode()
    origin.answers["/health"] = answer(health)
    origin.answers["/mcp"] = answer(b"hello", "Content-Type: text/plain")
    async with asyncio.timeout(60), client() as mcp:
        error = (await call(mcp, "get_flows"))["error"]
    assert error.startswith("get_flows failed: ")
    assert "text/plain" in error


# --- Which mitmproxy ---------------------------------------------------------


@pytest.fixture
async def two(
    proxy: Proxy, mitmdump: Mitmdump, tmp_path: Path
) -> AsyncIterator[tuple[int, int]]:
    """The ports of one in this folder, and one in another."""
    mitmdump.start(cwd=tmp_path)
    other = await mitmdump.instance()
    yield int(proxy.mcp.rpartition(":")[2]), other.port


async def test_choose_an_instance(
    two: tuple[int, int], monkeypatch: pytest.MonkeyPatch, mitmdump: Mitmdump
) -> None:
    here, there = two
    both = Bridge()
    # Without a choice, it is the one that was started in the client's folder.
    result = await call(both, "list_instances")
    assert result["in_use"] == here
    assert {i["mcp_port"] for i in result["instances"]} == {here, there}
    assert (await call(both, "select_instance", port=there))["in_use"] == there
    assert (await call(both, "get_status"))["program"] == "mitmdump"
    assert (await call(both, "list_instances"))["in_use"] == there

    # Another client is not affected.
    assert (await call(Bridge(), "list_instances"))["in_use"] == here

    with pytest.raises(ToolError, match="No mitmproxy is running on MCP port 1"):
        await both.call_tool("select_instance", {"port": 1})

    # The tools don't silently move on to other traffic.
    await mitmdump.stop()
    with pytest.raises(ToolError, match="was selected is not running") as error:
        await both.call_tool("clear_flows", {})
    assert [i["mcp_port"] for i in error.value.details["running"]] == [here]
    assert (await call(both, "list_instances"))["in_use"] is None

    monkeypatch.chdir("/")
    assert (await call(Bridge(), "list_instances"))["in_use"] == here


async def test_other_traffic_is_announced(
    two: tuple[int, int],
    monkeypatch: pytest.MonkeyPatch,
    mitmdump: Mitmdump,
    tmp_path: Path,
) -> None:
    here, there = two
    monkeypatch.chdir(tmp_path)
    both = Bridge()
    assert (await call(both, "get_status"))["program"] == "mitmdump"

    # Only the other one is left. A model may not notice that, and clear its flows.
    await mitmdump.stop()
    with pytest.raises(ToolError, match="is not running any more") as error:
        await both.call_tool("clear_flows", {})
    assert error.value.details["now_in_use"]["mcp_port"] == here
    assert (await call(both, "clear_flows"))["cleared"] == 0

    mitmdump.start(cwd=tmp_path)
    port = (await mitmdump.instance()).port
    with pytest.raises(ToolError, match="in the folder of this client") as error:
        await both.call_tool("get_flows", {})
    assert error.value.details["now_in_use"]["mcp_port"] == port
    assert "flows" in await call(both, "get_flows")

    # The same one again, after a restart
    await mitmdump.stop()
    mitmdump.start(cwd=tmp_path)
    await mitmdump.instance()
    assert "flows" in await call(both, "get_flows")


async def test_selected_one_is_restarted(
    proxy: Proxy, mitmdump: Mitmdump, tmp_path: Path
) -> None:
    """Its MCP port can change, or go to another mitmproxy."""
    here = int(proxy.mcp.rpartition(":")[2])
    proxy_port, first, second = free_port(), free_port(), free_port()
    mitmdump.start(cwd=tmp_path, listen_port=proxy_port, mcp_port=first)
    await mitmdump.instance()
    both = Bridge()
    await call(both, "select_instance", port=first)

    await mitmdump.stop()
    mitmdump.start(cwd=tmp_path, listen_port=proxy_port, mcp_port=second)
    await mitmdump.instance()
    assert (await call(both, "get_status"))["program"] == "mitmdump"
    assert (await call(both, "list_instances"))["in_use"] == second

    await mitmdump.stop()
    mitmdump.start(cwd=tmp_path, listen_port=free_port(), mcp_port=second)
    await mitmdump.instance()
    with pytest.raises(ToolError, match="was selected is not running") as error:
        await both.call_tool("clear_flows", {})
    running = {i["mcp_port"] for i in error.value.details["running"]}
    assert running == {here, second}
    await call(both, "select_instance", port=second)
    assert "cleared" in await call(both, "clear_flows")


async def test_unclear_which_instance(
    two: tuple[int, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir("/")
    with pytest.raises(ToolError, match="More than one mitmproxy") as error:
        await Bridge().call_tool("get_flows", {})
    assert {i["mcp_port"] for i in error.value.details["running"]} == set(two)
    assert (await call(Bridge(), "list_instances"))["in_use"] is None


async def test_a_frozen_one_does_not_hold_up_the_other(
    two: tuple[int, int], mitmdump: Mitmdump
) -> None:
    here, _ = two
    selected = Bridge()
    await call(selected, "select_instance", port=here)
    assert mitmdump.process
    mitmdump.process.send_signal(signal.SIGSTOP)
    for only_here in (Bridge(here), selected):
        async with asyncio.timeout(bridge.HEALTH_TIMEOUT / 2):
            assert "flow_count" in await call(only_here, "get_status")


async def test_port_from_the_command_line(two: tuple[int, int]) -> None:
    here, there = two
    async with asyncio.timeout(60), client("--port", str(there)) as mcp:
        tools = {tool.name for tool in (await mcp.list_tools()).tools}
        assert "get_flows" in tools
        assert not {"list_instances", "select_instance"} & tools
        assert (await call(mcp, "get_status"))["program"] == "mitmdump"

    # The user wants this client to use no other one.
    with pytest.raises(ToolError, match="on MCP port 1. .* ask the user") as error:
        await Bridge(1).call_tool("clear_flows", {})
    running = {i["mcp_port"] for i in error.value.details["running"]}
    assert running == {here, there}


async def test_instance_without_a_record(
    start_proxy: StartProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Clients in a sandbox can't read the records. The usual port still works."""
    port = free_port()
    monkeypatch.setattr(bridge, "DEFAULT_PORT", port)
    async with start_proxy(mcp_port=port):
        (instance,) = registry.read_all()
        registry.remove(instance)
        (found,) = await bridge.find_instances()
        assert found.instance == instance


async def test_records_of_dead_instances(origin: Origin, proxy: Proxy) -> None:
    (alive,) = registry.read_all()
    crashed = replace(alive, id="crashed", port=free_port())
    # Its port now belongs to something else, or to another mitmproxy.
    other_program = replace(alive, id="other", port=origin.port)
    earlier = replace(alive, id="earlier", started_at=1.0)
    for record in (crashed, other_program, earlier):
        registry.add(record)
    assert [f.instance for f in await bridge.find_instances()] == [alive]
    assert registry.read_all() == [alive]


async def test_other_versions(origin: Origin, proxy: Proxy) -> None:
    """One that describes itself in another way is not used, and not forgotten."""
    (alive,) = registry.read_all()
    registry.add(replace(alive, id="other", port=origin.port, started_at=1.0))
    origin.answers["/health"] = answer(b'{"server": "mitmproxy-mcp", "id": 5}')
    assert [f.instance for f in await bridge.find_instances()] == [alive]
    assert len(registry.read_all()) == 2


def test_folders_through_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")

    def found(port: int, folder: str) -> Found:
        cwd = str(tmp_path / folder)
        return Found(Instance("a", port, 1, "mitmweb", cwd, 1.0, "1"), True, [])

    monkeypatch.chdir(tmp_path / "real")
    both = [found(1, "link"), found(2, "elsewhere")]
    assert Bridge()._choose(both).instance.port == 1
