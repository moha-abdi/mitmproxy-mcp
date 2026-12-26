"""mitmdump with the addon as a script, in a process of its own."""

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from mitmproxy_mcp import registry

from .support import SCRIPT, Mitmdump, Origin, Proxy, free_port, until

REPOSITORY = Path(__file__).parent.parent


async def call(url: str, tool: str, **arguments: Any) -> Any:
    async with Client(url) as client:
        result = await client.call_tool(tool, arguments)
    assert result.content[0].type == "text"
    return json.loads(result.content[0].text)


@pytest.mark.parametrize("script", [SCRIPT, REPOSITORY / "addon.py"])
async def test_start_and_stop(mitmdump: Mitmdump, script: Path) -> None:
    mitmdump.start(script=script, cwd=Path("/"))
    instance = await mitmdump.instance()
    assert (instance.program, instance.cwd) == ("mitmdump", "/")
    assert (await call(instance.url, "get_flow_count"))["count"] == 0
    assert await mitmdump.stop() == 0
    assert f"MCP server listening at {instance.url}" in mitmdump.log
    assert "Traceback" not in mitmdump.log
    assert registry.read_all() == []


async def test_reload(mitmdump: Mitmdump, origin: Origin, tmp_path: Path) -> None:
    """mitmproxy reloads a script when its file changes."""
    script = Path(shutil.copy(SCRIPT, tmp_path / "addon.py"))
    mitmdump.start(script=script)
    before = await mitmdump.instance()
    (server,) = (await call(before.url, "get_status"))["servers"]
    proxy = f"http://{server['listen'][0]}"
    async with httpx2.AsyncClient(proxy=proxy, trust_env=False) as client:
        await client.get(origin.url())

    later = time.time() + 5
    os.utime(script, (later, later))
    await until(lambda: [i for i in registry.read_all() if i.id != before.id])

    (after,) = registry.read_all()
    assert mitmdump.log.count("MCP server listening") == 2
    # What was captured is still there.
    assert (await call(after.url, "get_flow_count"))["count"] == 1
    assert await mitmdump.stop() == 0
    assert "Traceback" not in mitmdump.log


async def test_reload_keeps_the_port(mitmdump: Mitmdump, tmp_path: Path) -> None:
    """Clients that were configured with the port have to find it again."""
    port = free_port()
    script = Path(shutil.copy(SCRIPT, tmp_path / "addon.py"))
    mitmdump.start(script=script, mcp_port=port)
    before = await mitmdump.instance()
    assert before.port == port
    async with httpx2.AsyncClient(trust_env=False) as client:
        async with client.stream("GET", f"http://127.0.0.1:{port}/sse") as stream:
            lines = stream.aiter_lines()
            assert await anext(lines) == "event: endpoint"
            later = time.time() + 5
            os.utime(script, (later, later))
            await until(lambda: [i for i in registry.read_all() if i.id != before.id])
            assert [i.port for i in registry.read_all()] == [port]
            async with asyncio.timeout(60):
                assert [line[:6] async for line in lines] == ["data: ", ""]
    assert "Traceback" not in mitmdump.log


async def test_port_is_taken(proxy: Proxy, mitmdump: Mitmdump, origin: Origin) -> None:
    """Several mitmproxies with the same config.yaml can run at once."""
    port = int(proxy.mcp.rpartition(":")[2])
    mitmdump.start(mcp_port=port)
    other = await mitmdump.instance()
    assert other.port != port
    assert f"listening at {other.url} (port {port} is in use)" in mitmdump.log
    assert {i.port for i in registry.read_all()} == {port, other.port}
    # They have nothing to do with each other.
    await proxy.fetch(origin.url())
    assert (await call(f"{proxy.mcp}/mcp", "get_flow_count"))["count"] == 1
    assert (await call(other.url, "get_flow_count"))["count"] == 0
    await mitmdump.stop()
    assert [i.port for i in registry.read_all()] == [port]


async def test_old_transport_name(mitmdump: Mitmdump) -> None:
    mitmdump.start(mcp_transport="sse")
    instance = await mitmdump.instance()
    assert (await call(instance.url, "get_flow_count"))["count"] == 0


@pytest.mark.parametrize(
    ("option", "value", "problem"),
    [
        ("mcp_transport", "tcp", "Unknown mcp_transport: tcp. Use one of: http"),
        ("mcp_port", "70000", "mcp_port must be between 0 and 65535"),
        ("mcp_max_flows", "0", "mcp_max_flows must be at least 1"),
        ("mcp_view_sync_actions", "x", "Invalid mcp_view_sync_actions value: x"),
        ("mcp_redact_patterns", "[", "mcp_redact_patterns is not valid JSON"),
    ],
)
async def test_invalid_options(
    mitmdump: Mitmdump, option: str, value: str, problem: str
) -> None:
    process = mitmdump.start(**{option: value})  # type: ignore[arg-type]
    assert await asyncio.to_thread(process.wait, 20) == 1
    assert problem in mitmdump.log


async def test_missing_packages(tmp_path: Path, confdir: str) -> None:
    """Homebrew's mitmproxy, for example, can't have other packages."""
    code = (
        "import sys; sys.modules['mcp'] = None\n"
        "from mitmproxy.tools.main import mitmdump\n"
        "mitmdump(sys.argv[1:])"
    )
    options = ["-s", str(SCRIPT), "-p", "0", "--set", f"confdir={confdir}"]
    process = await asyncio.create_subprocess_exec(
        *(sys.executable, "-c", code, *options),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), 20)
    assert process.returncode == 1
    assert b"mitmproxy-mcp can't start: " in output
    assert f"This mitmproxy runs in {sys.prefix}".encode() in output
    assert b"mitmproxy-mcp#installation" in output


# --- stdio -------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_mitmdump_started_by_the_client(confdir: str, mode: Any) -> None:
    options = ["-s", str(SCRIPT), "-p", "0", "--set", f"confdir={confdir}"]
    options += ["--set", "mcp_transport=stdio", "--set", "listen_host=127.0.0.1"]
    command = str(Path(sys.executable).with_name("mitmdump"))
    parameters = StdioServerParameters(
        command=command, args=options, env={**os.environ}
    )
    async with asyncio.timeout(60), Client(parameters, mode=mode) as client:
        result = await client.call_tool("get_flow_count", {})
        assert not result.is_error
    # This one is only for its client, so others don't look for it.
    assert registry.read_all() == []


async def ask(process: subprocess.Popen[bytes], method: str, params: Any) -> Any:
    """Send a request to its stdin, and return the result."""
    assert process.stdin and process.stdout
    message = {"jsonrpc": "2.0", "id": method, "method": method, "params": params}
    process.stdin.write(json.dumps(message).encode() + b"\n")
    process.stdin.flush()
    answer = await asyncio.wait_for(asyncio.to_thread(process.stdout.readline), 20)
    return json.loads(answer)["result"]


async def initialize(process: subprocess.Popen[bytes]) -> None:
    about = {"name": "test", "version": "1"}
    params = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": about}
    result = await ask(process, "initialize", params)
    assert result["serverInfo"]["name"] == "mitmproxy-mcp"
    assert process.stdin
    process.stdin.write(b'{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
    process.stdin.flush()


async def test_stdio_ends_with_its_client(mitmdump: Mitmdump) -> None:
    pipe = subprocess.PIPE
    process = mitmdump.start(mcp_transport="stdio", stdin=pipe, stdout=pipe)
    assert process.stdin and process.stdout
    await initialize(process)
    process.stdin.close()
    # Otherwise it would keep its proxy port, and the next one could not start.
    assert await asyncio.to_thread(process.wait, 20) == 0
    # mitmproxy prints to stdout as well, which the client would not understand.
    assert process.stdout.read() == b""
    assert "MCP server running on stdio" in mitmdump.log


async def test_client_that_quits_before_its_answer(mitmdump: Mitmdump) -> None:
    """While mitmdump is still starting, for example."""
    pipe = subprocess.PIPE
    process = mitmdump.start(mcp_transport="stdio", stdin=pipe, stdout=pipe)
    assert process.stdin and process.stdout
    process.stdout.close()
    process.stdin.write(
        b'{"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}}\n'
    )
    process.stdin.flush()
    assert await asyncio.to_thread(process.wait, 60) == 0
    assert "Traceback" not in mitmdump.log


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
async def test_stdio_can_be_stopped(mitmdump: Mitmdump, number: int) -> None:
    """Also while the client keeps the pipe open."""
    pipe = subprocess.PIPE
    process = mitmdump.start(mcp_transport="stdio", stdin=pipe, stdout=pipe)
    await initialize(process)
    process.send_signal(number)
    assert await asyncio.to_thread(process.wait, 20) == 0
    assert process.stdout and process.stdout.read() == b""
    assert "Traceback" not in mitmdump.log


async def test_stdio_and_a_reload(mitmdump: Mitmdump, tmp_path: Path) -> None:
    """The client stays connected. It has no way to connect again."""
    loads = tmp_path / "loads"
    script = tmp_path / "addon.py"
    script.write_text(f"{SCRIPT.read_text()}\nopen({str(loads)!r}, 'a').write('x')\n")
    pipe = subprocess.PIPE
    process = mitmdump.start(script, stdin=pipe, stdout=pipe, mcp_transport="stdio")
    await initialize(process)
    later = time.time() + 5
    os.utime(script, (later, later))
    await until(lambda: loads.read_text() == "xx")
    result = await ask(process, "tools/call", {"name": "get_flow_count"})
    assert '"count": 0' in result["content"][0]["text"]
    assert process.stdin
    process.stdin.close()
    assert await asyncio.to_thread(process.wait, 20) == 0
    assert "Traceback" not in mitmdump.log


async def test_stdio_without_a_client(mitmdump: Mitmdump, origin: Origin) -> None:
    """With stdin from /dev/null, like in a service, the proxy just runs."""
    process = mitmdump.start(mcp_transport="stdio", listen_port=(port := free_port()))
    await until(lambda: "MCP server running on stdio" in mitmdump.log)
    proxy = f"http://127.0.0.1:{port}"
    async with httpx2.AsyncClient(proxy=proxy, trust_env=False) as client:
        assert (await client.get(origin.url("/x"))).text == "ok"
    assert process.poll() is None
    assert await mitmdump.stop() == 0
    assert "GET " in mitmdump.log
