"""MCP tools for querying captured traffic."""

import asyncio
import json
from collections import Counter
from typing import Any

from mitmproxy import http, tcp, udp

from ..definitions import BODY_LIMIT
from ..har import save_har
from ..search import Search, address, everything, headers
from ..serialize import (
    describe,
    describe_request,
    describe_response,
    format_time,
    message_text,
    state,
    summarize,
)
from ..server import ToolError
from ..storage import get_storage
from ..view_sync import get_view, notify_updated, program
from .common import find_flow, find_http_flow

# Larger HAR exports are saved to a file. Models can't read that much at once.
INLINE_HAR_SIZE = 50_000


async def _get_flows(arguments: dict[str, Any]) -> dict[str, Any]:
    offset, limit = arguments.get("offset", 0), arguments.get("limit", 50)
    kind = arguments.get("type", "http")
    everything_captured = get_storage().all()
    flows = [f for f in everything_captured if kind in (f.type, "all")]

    if arguments.get("marked"):
        flows = [f for f in flows if f.marked]
    if "method" in arguments:
        method = arguments["method"].upper()
        flows = [
            f
            for f in flows
            if isinstance(f, http.HTTPFlow) and f.request.method.upper() == method
        ]
    if "status_code" in arguments:
        status_code = arguments["status_code"]
        flows = [
            f
            for f in flows
            if isinstance(f, http.HTTPFlow)
            and f.response is not None
            and f.response.status_code == status_code
        ]
    note = None
    if arguments.get("url_pattern"):
        search = Search(arguments["url_pattern"])
        flows = [match.flow for match in await search.run(flows, address)]
        note = search.note

    page = flows[offset : offset + limit]
    result: dict[str, Any] = {
        "total": len(flows),
        "offset": offset,
        "limit": limit,
        "count": len(page),
        "flows": [summarize(flow) for flow in page],
    }
    others = Counter(f.type for f in everything_captured if kind not in (f.type, "all"))
    if others:
        result["flows_of_other_types"] = others
    if note is not None:
        result["note"] = note
    return result


async def _search_flows(arguments: dict[str, Any]) -> dict[str, Any]:
    offset, limit = arguments.get("offset", 0), arguments.get("limit", 50)
    texts_of = everything if arguments.get("include_bodies") else headers
    search = Search(arguments["pattern"])
    matches = await search.run(get_storage().all(), texts_of)

    page = matches[offset : offset + limit]
    shown = await search.show(page, texts_of)
    result: dict[str, Any] = {
        "pattern": arguments["pattern"],
        "total": len(matches),
        "offset": offset,
        "count": len(page),
        "flows": [
            {**summarize(match.flow), "match": where}
            for match, where in zip(page, shown)
        ],
    }
    if search.note is not None:
        result["note"] = search.note
    elif not matches and texts_of is headers:
        result["note"] = "Bodies were not searched. Set include_bodies to do that."
    return result


async def _get_flow_messages(arguments: dict[str, Any]) -> dict[str, Any]:
    flow = find_flow(arguments["flow_id"])
    messages: Any
    if isinstance(flow, http.HTTPFlow) and flow.websocket is not None:
        messages, kind = flow.websocket.messages, "websocket"
    elif isinstance(flow, (tcp.TCPFlow, udp.UDPFlow)):
        messages, kind = flow.messages, flow.type
    else:
        raise ToolError(f"Not a WebSocket, TCP or UDP flow: {flow.id}")

    offset = arguments.get("offset", 0)
    if offset < 0:
        offset = max(len(messages) + offset, 0)
    page = messages[offset : offset + arguments.get("limit", 50)]
    message_limit = arguments.get("message_limit", 500)

    shown = []
    for index, message in enumerate(page, offset):
        text, note = await message_text(message, flow, message_limit)
        entry = {
            "index": index,
            "from": "client" if message.from_client else "server",
            "timestamp": format_time(message.timestamp),
            "size": len(message.content),
            "text": text,
        }
        if note is not None:
            entry["note"] = note
        if getattr(message, "dropped", False):
            entry["dropped"] = True
        shown.append(entry)
        await asyncio.sleep(0)  # Decoding many takes a while. Let traffic through.
    return {
        "flow_id": flow.id,
        "type": kind,
        "total": len(messages),
        "offset": offset,
        "count": len(shown),
        "messages": shown,
    }


def _set_marker(flow_id: str, marker: str) -> dict[str, Any]:
    flow = find_flow(flow_id)
    flow.marked = marker
    notify_updated(flow)
    return {
        "status": "success",
        "flow_id": flow_id,
        "marker": marker,
        "message": "Flow marked" if marker else "Flow unmarked",
    }


def _focus(arguments: dict[str, Any]) -> dict[str, Any]:
    view = get_view()
    if view is None or program() != "mitmproxy":
        raise ToolError(
            "Only the mitmproxy console has a focus that tools can move. "
            f"This is {program()}."
        )
    if "flow_id" in arguments:
        flow = find_flow(arguments["flow_id"])
        if flow not in view:
            raise ToolError(f"Flow is hidden by the current view filter: {flow.id}")
    else:
        index = arguments["index"]
        if not -len(view) <= index < len(view):
            raise ToolError(f"index out of bounds: {index}", view_length=len(view))
        flow = view[index % len(view)]

    view.focus.flow = flow
    return {
        "status": "success",
        "flow_id": flow.id,
        "focus_index": view.focus.index,
        "message": "Focused flow in mitmproxy view",
    }


def _clear_flows() -> dict[str, Any]:
    cleared, kept = get_storage().clear()
    result: dict[str, Any] = {
        "cleared": cleared,
        "message": f"Cleared {cleared} flows",
    }
    if kept:
        result["kept"] = Counter(state(flow) for flow in kept)
        result["note"] = "Flows that are not over yet were kept."
        if "paused" in result["kept"]:
            result["note"] += (
                " The clients of paused flows are waiting. Use resume_flow, resume_all "
                "or drop_flow."
            )
    return result


async def _export_flows(arguments: dict[str, Any]) -> dict[str, Any]:
    if "flow_ids" in arguments:
        flows = [find_http_flow(flow_id) for flow_id in arguments["flow_ids"]]
    else:
        flows = [
            flow
            for flow in reversed(get_storage().all())
            if isinstance(flow, http.HTTPFlow)
        ]

    path, failed = await save_har(flows)
    size = path.stat().st_size
    result: dict[str, Any] = {}
    if size <= INLINE_HAR_SIZE and not arguments.get("to_file"):
        result = json.loads(path.read_text(encoding="utf-8"))
        # The result has a line for each value, which can take twice as much.
        if len(json.dumps(result, indent=2)) <= INLINE_HAR_SIZE:
            path.unlink()
        else:
            result = {}
    if not result:
        result = {"path": str(path), "entries": len(flows) - len(failed), "size": size}
    if failed:
        result["failed_flow_ids"] = failed
    return result


async def handle_flow_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run a flow tool. The arguments have been checked against its schema."""
    if name == "get_flows":
        return await _get_flows(arguments)

    elif name == "get_flow_by_id":
        flow = find_flow(arguments["flow_id"])
        return await describe(flow, limit=arguments.get("body_limit", BODY_LIMIT))

    elif name == "search_flows":
        return await _search_flows(arguments)

    elif name in ("get_flow_request", "get_flow_response"):
        http_flow = find_http_flow(arguments["flow_id"])
        part = {
            "offset": arguments.get("body_offset", 0),
            "limit": arguments.get("body_limit", BODY_LIMIT),
            "encoding": arguments.get("body_encoding", "text"),
        }
        if name == "get_flow_request":
            return await describe_request(http_flow, **part)
        if http_flow.response is None:
            if http_flow.error is not None:
                raise ToolError(f"The request failed: {http_flow.error.msg}")
            raise ToolError(f"No response yet for flow: {http_flow.id}")
        return await describe_response(http_flow, **part)

    elif name == "get_flow_messages":
        return await _get_flow_messages(arguments)

    elif name == "mark_flow":
        return _set_marker(arguments["flow_id"], ":default:")

    elif name == "unmark_flow":
        return _set_marker(arguments["flow_id"], "")

    elif name in ("focus_flow", "focus_flow_index"):
        return _focus(arguments)

    elif name == "clear_flows":
        return _clear_flows()

    elif name == "get_flow_count":
        storage = get_storage()
        flows = storage.all()
        return {
            "count": len(flows),
            "by_type": Counter(flow.type for flow in flows),
            "max_flows": storage.max_flows,
        }

    elif name == "export_flows":
        return await _export_flows(arguments)

    raise ToolError(f"Unknown tool: {name}")
