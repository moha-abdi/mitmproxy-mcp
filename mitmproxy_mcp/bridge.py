"""`mitmproxy-mcp connect`: an MCP server on stdio, backed by a running mitmproxy.

The MCP client starts this process and talks to it. It answers the client
right away, whether or not mitmproxy is running, and looks for mitmproxy only
when a tool is called. So the client never sees a failed server, mitmproxy can
be started, stopped and restarted at any time, and several clients and several
mitmproxies can be open at once.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp.types as types
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import CONNECTION_CLOSED

from . import registry
from .definitions import ALL_TOOLS
from .registry import Instance
from .server import SERVER_NAME, ToolError, build_server, root_cause, tool_result
from .transport import DEFAULT_PORT, serve_stdio

# A healthy instance answers in milliseconds, but it shares one event loop with
# the proxy, so leave room for a busy one.
HEALTH_TIMEOUT = 5.0

# Longer than the slowest tool: a replay waits up to 100 seconds for its answer.
CALL_TIMEOUT = 120.0

NOT_RUNNING = (
    "mitmproxy is not running, or it runs without the mitmproxy-mcp addon or with "
    "another version of it."
)

BRIDGE_TOOLS: list[types.Tool] = [
    types.Tool(
        name="list_instances",
        description="List the mitmproxy instances running on this machine and show which one the other tools use. Only needed when more than one is running.",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        annotations=types.ToolAnnotations(read_only_hint=True),
    ),
    types.Tool(
        name="select_instance",
        description="Choose which running mitmproxy the other tools use, by its MCP port from list_instances.",
        input_schema={
            "type": "object",
            "properties": {
                "port": {
                    "type": "integer",
                    "description": "The instance's MCP port (mcp_port in list_instances), not its proxy port",
                },
            },
            "required": ["port"],
            "additionalProperties": False,
        },
        annotations=types.ToolAnnotations(
            read_only_hint=False, destructive_hint=False, idempotent_hint=True
        ),
    ),
]


@dataclass(frozen=True)
class Found:
    """An instance that something is listening for."""

    instance: Instance
    responding: bool
    proxy: list[dict[str, Any]]
    """The proxy servers it runs, as reported by the instance."""

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "mcp_port": self.instance.port,
            "program": self.instance.program,
            "proxy": self.proxy,
            "started_in": self.instance.cwd,
            "pid": self.instance.pid,
            "version": self.instance.version,
        }
        if not self.responding:
            result["status"] = "not responding"
        return result

    def is_restarted(self, earlier: "Found") -> bool:
        """If the user would call this the same mitmproxy as `earlier`. The MCP port
        doesn't say that: it is the first free one."""
        return (
            bool(self.proxy)
            and self.proxy == earlier.proxy
            and _same_folder(self.instance.cwd, earlier.instance.cwd)
        )


async def _check(http: httpx2.AsyncClient, port: int) -> Any:
    """What /health on this port says. None if nothing is listening there."""
    try:
        response = await http.get(f"http://127.0.0.1:{port}/health")
        return response.json() if response.status_code == 200 else {}
    except httpx2.ConnectError:
        return None
    except ValueError:
        return {}


async def find_instances(port: int | None = None, only: bool = False) -> list[Found]:
    """The instances that are running now, newest first.

    Also looks at `port`, or else at the usual one, for instances whose record
    can't be seen from here, such as one started by another user. `only` looks
    nowhere else.
    """
    records = registry.read_all()
    found: list[Found] = []

    async def check(port: int) -> None:
        recorded = [record for record in records if record.port == port]
        try:
            health = await _check(http, port)
        except httpx2.HTTPError:
            # Something accepted the connection but didn't answer.
            found.extend(Found(record, False, []) for record in recorded[:1])
            return
        current = None
        if isinstance(health, dict) and health.get("server") == SERVER_NAME:
            try:
                current = Instance.from_dict(health)
            except ValueError:
                return  # Of a version that describes itself differently.
            found.append(Found(current, True, health.get("proxy", [])))
        for record in recorded:
            if current is None or record.id != current.id:
                registry.remove(record)

    async with (
        httpx2.AsyncClient(timeout=HEALTH_TIMEOUT, trust_env=False) as http,
        anyio.create_task_group() as tasks,
    ):
        recorded_ports = {record.port for record in records if not only}
        for candidate in recorded_ports | {port or DEFAULT_PORT}:
            tasks.start_soon(check, candidate)
    return sorted(found, key=lambda f: f.instance.started_at, reverse=True)


def _same_folder(a: str, b: str) -> bool:
    try:
        return Path(a).resolve() == Path(b).resolve()
    except OSError:
        return a == b


def _on_port(port: int, found: list[Found], what_to_do: str) -> Found:
    for candidate in found:
        if candidate.instance.port == port:
            return candidate
    raise ToolError(
        f"No mitmproxy is running on MCP port {port}. {what_to_do}",
        running=[f.to_dict() for f in found],
    )


async def _raise_server_error(response: httpx2.Response) -> None:
    """mitmproxy answers like this while it stops. The SDK would hide the status."""
    if response.is_server_error:
        response.raise_for_status()


class Bridge:
    """Passes tool calls on to a running mitmproxy, and decides which one.

    Clearing or replaying flows in the wrong one would be worse than an error.
    """

    def __init__(self, port: int | None = None) -> None:
        """With a `port`, only the instance on that MCP port is used."""
        self._port = port
        self._selected: Found | None = None
        self._used: Instance | None = None
        """The instance that the client knows about."""

    async def call_tool(
        self, name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        if name == "list_instances":
            return self._list(await find_instances(self._port))
        if name == "select_instance":
            found = await find_instances(self._port)
            self._selected = _on_port(
                arguments["port"], found, "Use the mcp_port of one that is."
            )
            return self._list(found)

        found = await self._find()
        chosen = self._choose(found)
        if not chosen.responding:
            raise ToolError(
                f"mitmproxy (pid {chosen.instance.pid}) is running but did not answer "
                f"within {HEALTH_TIMEOUT:.0f} seconds. It may be suspended, for "
                "example with Ctrl+Z."
            )
        self._announce(chosen, found)
        return await self._forward(chosen.instance, name, arguments)

    async def _find(self) -> list[Found]:
        """The running instances. If it is clear which one to use, only that one,
        because another one that is suspended would hold up every call."""
        found: list[Found] = []
        if self._port is not None:
            found = await find_instances(self._port, only=True)
        elif self._selected is not None:
            selected = self._selected.instance
            for candidate in await find_instances(selected.port, only=True):
                if candidate.instance.id == selected.id:
                    found = [candidate]
        return found or await find_instances(self._port)

    def _choose(self, found: list[Found]) -> Found:
        """Pick the instance to use, or raise ToolError saying what to do."""
        if not found:
            raise ToolError(
                f"{NOT_RUNNING} Start or restart mitmproxy, mitmweb or mitmdump and "
                "call the tool again. There is no need to restart this MCP server."
            )
        if self._port is not None:
            reason = "This client is set up to use no other one, so ask the user."
            return _on_port(self._port, found, reason)

        running = [f.to_dict() for f in found]
        if self._selected is not None:
            selected = self._selected
            same = [f for f in found if f.instance.id == selected.instance.id]
            same += [f for f in found if f.is_restarted(selected)]
            if same:
                self._selected = same[0]
                return same[0]
            raise ToolError(
                "The mitmproxy that was selected is not running any more. Call "
                "select_instance with the mcp_port of another one to use that.",
                running=running,
            )

        if len(found) == 1:
            return found[0]
        here = [f for f in found if _same_folder(f.instance.cwd, os.getcwd())]
        if len(here) == 1:
            return here[0]
        raise ToolError(
            "More than one mitmproxy is running. Call select_instance with the "
            "mcp_port of the one to use.",
            running=running,
        )

    def _announce(self, chosen: Found, found: list[Found]) -> None:
        """Say once that the tools go on with another mitmproxy than before.

        It has other traffic, so this could clear or replay the wrong flows. But a
        restarted one is not worth a word.
        """
        before, now = self._used, chosen.instance
        self._used = now
        if self._port is not None or self._selected is not None:
            return
        if before is None or before.id == now.id:
            return
        if any(other.instance.id == before.id for other in found):
            reason = "A new one was started in the folder of this client."
        elif _same_folder(before.cwd, now.cwd):
            return
        else:
            reason = "The one that was used before is not running any more."
        raise ToolError(
            f"Nothing was done, because this would go to another mitmproxy. {reason} "
            "If the one below is right, call the tool again. If not, use "
            "select_instance or ask the user.",
            now_in_use=chosen.to_dict(),
        )

    def _list(self, found: list[Found]) -> types.CallToolResult:
        in_use: int | None = None
        try:
            self._used = self._choose(found).instance
            in_use = self._used.port
        except ToolError:
            pass
        return tool_result(
            {"in_use": in_use, "instances": [f.to_dict() for f in found]}
        )

    async def _forward(
        self, instance: Instance, name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        try:
            async with (
                httpx2.AsyncClient(
                    timeout=CALL_TIMEOUT,
                    trust_env=False,
                    event_hooks={"response": [_raise_server_error]},
                ) as http,
                Client(
                    streamable_http_client(instance.url, http_client=http),
                    mode="2026-07-28",
                ) as client,
            ):
                # client.call_tool() would also list all tools, to check the result.
                params = types.CallToolRequestParams(name=name, arguments=arguments)
                return await client.session.send_request(
                    types.CallToolRequest(params=params), types.CallToolResult
                )
        except Exception as e:
            cause = root_cause(e)
            closed = isinstance(cause, MCPError) and cause.code == CONNECTION_CLOSED
            if isinstance(cause, httpx2.TimeoutException):
                problem = f"mitmproxy did not answer within {CALL_TIMEOUT:.0f} seconds"
            elif closed or isinstance(cause, httpx2.HTTPError):
                problem = "mitmproxy was stopped or restarted before it answered"
            else:
                raise cause from None
            raise ToolError(
                f"{problem}. {name} may or may not have been carried out."
            ) from None


async def run(port: int | None = None) -> None:
    bridge = Bridge(port)
    # With a port, there is nothing to select.
    tools = ALL_TOOLS if port is not None else ALL_TOOLS + BRIDGE_TOOLS
    await serve_stdio(build_server(tools, bridge.call_tool))
