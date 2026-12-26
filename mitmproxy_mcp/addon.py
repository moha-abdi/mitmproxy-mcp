"""mitmproxy addon with MCP server for querying captured traffic."""

import asyncio
import json
import logging
import os
import re
import sys
import time
import uuid
from collections.abc import Coroutine, Sequence
from typing import Any, cast

from mitmproxy import ctx, exceptions, hooks
from mitmproxy.addonmanager import Loader
from mitmproxy.addons.intercept import Intercept
from mitmproxy.flow import Flow
from mitmproxy.log import ALERT
from mitmproxy.proxy.layers.websocket import Fragmentizer
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from . import __version__, registry
from .definitions import ALL_TOOLS
from .privacy import init_redaction_engine, reset_redaction_engine
from .server import SERVER_NAME, build_server
from .storage import FlowStorage, set_storage
from .tools import call_tool
from .tools.config import proxy_servers
from .transport import DEFAULT_PORT, HttpEndpoint, serve_stdio
from .view_sync import parse_view_sync_actions, program

logger = logging.getLogger(__name__)

# "sse" is the old name for "http" and serves the same endpoints.
TRANSPORTS = ("http", "sse", "stdio")

# mitmproxy keeps what these log at any level, and they log whole tool results.
_NOISY_LOGGERS = ("mcp", "sse_starlette", "uvicorn", "httpx2", "httpcore2")

# Serves the client that started mitmdump. It can't connect a second time, so this
# goes on when mitmproxy reloads the script, until the process or the client ends.
_stdio_task: asyncio.Task[None] | None = None


def _parse_redact_patterns(raw: str) -> list[str]:
    """Check the mcp_redact_patterns option, so a typo is reported at startup."""
    if not raw:
        return []
    try:
        patterns = json.loads(raw)
    except ValueError as e:
        raise exceptions.OptionsError(
            f"mcp_redact_patterns is not valid JSON: {e}"
        ) from None
    if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
        raise exceptions.OptionsError(
            'mcp_redact_patterns must be a JSON array of strings, e.g. ["secret"]'
        )
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as e:
            raise exceptions.OptionsError(
                f"mcp_redact_patterns has an invalid regex {pattern!r}: {e}"
            ) from None
    return patterns


class MCPAddon:
    def __init__(self) -> None:
        self._server = build_server(ALL_TOOLS, call_tool)
        self._storage = FlowStorage()
        set_storage(self._storage)

        self._running = False
        self._endpoint: HttpEndpoint | None = None
        self._instance: registry.Instance | None = None
        self._server_task: asyncio.Task[None] | None = None

    def load(self, loader: Loader) -> None:
        loader.add_option(
            "mcp_transport",
            str,
            "http",
            "MCP transport: http, or stdio when an MCP client launches mitmdump",
            choices=TRANSPORTS,
        )
        loader.add_option(
            "mcp_port",
            int,
            DEFAULT_PORT,
            "MCP server port. If it is taken, the next free port is used.",
        )
        loader.add_option(
            "mcp_max_flows",
            int,
            1000,
            "How many flows mitmdump keeps for MCP tools. mitmproxy and mitmweb keep all.",
        )
        loader.add_option(
            "mcp_redact",
            bool,
            False,
            "Redact sensitive data (tokens, keys, passwords) before sending to AI",
        )
        loader.add_option(
            "mcp_redact_patterns",
            str,
            "",
            'JSON array of custom regex patterns to redact (e.g., \'["secret", "token"]\')',
        )
        loader.add_option(
            "mcp_view_sync_actions",
            str,
            "all",
            "Sync MCP actions to mitmproxy view: all, none, replay, clear, or replay,clear",
        )
        loader.add_option(
            "mcp_settable_options",
            Sequence[str],
            [],
            "More mitmproxy options that MCP tools may change, such as map_remote",
        )

    def configure(self, updated: set[str]) -> None:
        if "mcp_transport" in updated and ctx.options.mcp_transport not in TRANSPORTS:
            raise exceptions.OptionsError(
                f"Unknown mcp_transport: {ctx.options.mcp_transport}. "
                f"Use one of: {', '.join(TRANSPORTS)}"
            )
        if "mcp_port" in updated and not 0 <= ctx.options.mcp_port <= 65535:
            raise exceptions.OptionsError("mcp_port must be between 0 and 65535")

        if "mcp_max_flows" in updated:
            max_flows = int(cast(int, ctx.options.mcp_max_flows))
            if max_flows < 1:
                raise exceptions.OptionsError("mcp_max_flows must be at least 1")
            self._storage.set_max_flows(max_flows)

        if "mcp_redact" in updated or "mcp_redact_patterns" in updated:
            patterns = _parse_redact_patterns(
                cast(str, ctx.options.mcp_redact_patterns)
            )
            if ctx.options.mcp_redact:
                init_redaction_engine(patterns)
            else:
                reset_redaction_engine()

        if "mcp_view_sync_actions" in updated:
            raw_value = cast(str, ctx.options.mcp_view_sync_actions)
            try:
                parse_view_sync_actions(raw_value)
            except ValueError as e:
                raise exceptions.OptionsError(str(e)) from e

        if self._running and updated & {"mcp_transport", "mcp_port"}:
            self._stop()
            self._start()

    # mitmproxy calls running() and done() from synchronous code when it reloads
    # a script, so neither may be async.

    def running(self) -> None:
        self._running = True
        for name in _NOISY_LOGGERS:
            logging.getLogger(name).setLevel(logging.WARNING)
        self._add_interception()
        # It cuts edited WebSocket messages every 4000 bytes, also within characters.
        Fragmentizer.FRAGMENT_SIZE = 2**30
        self._start()

    def done(self) -> None:
        self._running = False
        self._stop()

    @staticmethod
    def _add_interception() -> None:
        """mitmdump comes without the addon that pauses flows."""
        addons = ctx.master.addons
        if addons.get("intercept") is None:
            intercept = Intercept()
            addons.add(intercept)
            # It has not seen the options in config.yaml yet.
            addons.invoke_addon_sync(
                intercept, hooks.ConfigureHook({"intercept", "intercept_active"})
            )

    def _start(self) -> None:
        global _stdio_task
        if ctx.options.mcp_transport == "stdio":
            if not sys.stdin.isatty():
                _stdio_task = _stdio_task or self._run(self._serve_stdio())
                return
            logger.warning(
                "mcp_transport stdio is for MCP clients that launch mitmdump. "
                "This is a terminal, so using http instead."
            )

        wanted = int(cast(int, ctx.options.mcp_port))
        endpoint = HttpEndpoint(self._server, self._describe)
        try:
            port = endpoint.open(wanted)
        except OSError as e:
            # Not an error: mitmproxy exits when one is logged during startup.
            logger.warning("MCP server not started, no port available: %s", e)
            return

        self._endpoint = endpoint
        self._instance = registry.Instance(
            id=uuid.uuid4().hex,
            port=port,
            pid=os.getpid(),
            program=program(),
            cwd=os.getcwd(),
            started_at=time.time(),
            version=__version__,
        )
        self._server_task = self._run(endpoint.serve())
        try:
            registry.add(self._instance)
        except OSError as e:
            logger.warning(
                "Could not record this instance, so `mitmproxy-mcp connect` will "
                "only find it on port %d: %s",
                DEFAULT_PORT,
                e,
            )

        if wanted in (0, port):
            logger.info("MCP server listening at %s", self._instance.url)
        else:
            logger.log(
                ALERT,
                "MCP server listening at %s (port %d is in use)",
                self._instance.url,
                wanted,
            )

    async def _serve_stdio(self) -> None:
        if await serve_stdio(self._server):
            # The client that launched mitmdump is gone. Don't keep its port.
            ctx.master.shutdown()

    def _run(self, server: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        task = asyncio.get_running_loop().create_task(server)
        task.add_done_callback(self._report_failure)
        return task

    @staticmethod
    def _report_failure(task: asyncio.Task[None]) -> None:
        if not task.cancelled() and (error := task.exception()) is not None:
            logger.error("MCP server stopped: %s", error, exc_info=error)

    def _stop(self) -> None:
        if self._instance is not None:
            registry.remove(self._instance)
            self._instance = None
        if self._endpoint is not None:
            # Ends the server task as well.
            self._endpoint.close()
            self._endpoint = None

    def _describe(self) -> dict[str, Any]:
        """What this instance reports at /health."""
        instance = self._instance.to_dict() if self._instance is not None else {}
        return {"server": SERVER_NAME, **instance, "proxy": proxy_servers()}

    def server_connected(self, data: ServerConnectionHookData) -> None:
        if self._endpoint is not None and data.server.sockname and data.server.peername:
            self._endpoint.proxy_connected(data.server.sockname, data.server.peername)

    def server_disconnected(self, data: ServerConnectionHookData) -> None:
        if self._endpoint is not None and data.server.sockname:
            self._endpoint.proxy_disconnected(data.server.sockname)

    def update(self, flows: Sequence[Flow]) -> None:
        # Comes after every other event about a flow, and when it was edited.
        for flow in flows:
            self._storage.updated(flow)


addons = [MCPAddon()]
