"""The code behind the tools in definitions.py."""

import asyncio
from typing import Any

import mcp.types as types

from ..definitions import CONFIG_TOOLS, FLOW_TOOLS, INTERCEPT_TOOLS, REPLAY_TOOLS
from ..server import tool_result
from .config import handle_config_tool
from .flows import handle_flow_tool
from .intercept import handle_intercept_tool
from .replay import handle_replay_tool

_HANDLERS = {
    tool.name: handler
    for tools, handler in (
        (FLOW_TOOLS, handle_flow_tool),
        (REPLAY_TOOLS, handle_replay_tool),
        (INTERCEPT_TOOLS, handle_intercept_tool),
        (CONFIG_TOOLS, handle_config_tool),
    )
    for tool in tools
}


async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
    """Run a tool inside mitmproxy."""
    result = await _HANDLERS[name](name, arguments)
    # In a thread, because redacting a large result takes a while.
    return await asyncio.to_thread(tool_result, result)
