"""MCP tools for replaying and modifying HTTP requests."""

import time
import uuid
from typing import Any

from mitmproxy import http

from ..definitions import DEFAULT_TIMEOUT, RESPONSE_LIMIT
from ..edit import copy_request, missing_headers, new_flow
from ..replay import replay, send
from ..serialize import describe_response, duration_ms, shown_url, summarize
from ..server import ToolError
from ..storage import get_storage
from ..view_sync import get_view, should_sync_action
from .common import find_http_flow


async def _outcome(flow: http.HTTPFlow, arguments: dict[str, Any]) -> dict[str, Any]:
    """How sending a request went."""
    result: dict[str, Any] = {
        "status": "error" if flow.error else "success",
        "status_code": flow.response.status_code if flow.response else None,
        "error": flow.error.msg if flow.error else None,
        "duration_ms": duration_ms(flow),
    }
    if flow.response is not None:
        limit = arguments.get("body_limit", RESPONSE_LIMIT)
        result["response"] = await describe_response(flow, limit=limit)
    return result


async def _replay_request(arguments: dict[str, Any], timeout: float) -> dict[str, Any]:
    original = find_http_flow(arguments["flow_id"])
    in_place = should_sync_action("replay")
    if in_place:
        flow = original
        failure = await replay(flow, timeout)
    else:
        flow = copy_request(original)
        failure = None
        await send(flow, timeout)

    result = {
        "original_flow_id": original.id,
        "new_flow_id": flow.id,
        "replayed_in_place": in_place,
    }
    if failure is not None:
        note = "Nothing was replaced. The flow still has what was captured before."
        return result | {
            "status": "error",
            "status_code": None,
            "error": failure,
            "note": note,
        }
    return result | await _outcome(flow, arguments)


async def _send_request(arguments: dict[str, Any], timeout: float) -> dict[str, Any]:
    flow = new_flow(arguments)
    await send(flow, timeout)
    return {
        "flow_id": flow.id,
        "method": flow.request.method,
        "url": shown_url(flow.request),
        **await _outcome(flow, arguments),
    }


async def _modify_and_send(arguments: dict[str, Any], timeout: float) -> dict[str, Any]:
    original = find_http_flow(arguments["flow_id"])
    missing = missing_headers(original.request, arguments)
    flow = copy_request(original, arguments)
    await send(flow, timeout)
    changes = {
        "method": arguments.get("method"),
        "url": arguments.get("url"),
        "headers_added": list(arguments.get("headers", {})),
        "headers_removed": [
            name for name in arguments.get("remove_headers", []) if name not in missing
        ],
        "body_modified": "body" in arguments,
    }
    if missing:
        changes["headers_not_found"] = missing
    return {
        "original_flow_id": original.id,
        "new_flow_id": flow.id,
        "modifications": changes,
        **await _outcome(flow, arguments),
    }


async def _duplicate_flow(arguments: dict[str, Any]) -> dict[str, Any]:
    original = find_http_flow(arguments["flow_id"])
    state = original.get_state()
    state.update(
        id=str(uuid.uuid4()),
        intercepted=False,
        backup=None,
        timestamp_created=time.time(),
    )
    flow = http.HTTPFlow.from_state(state)

    view = get_view()
    if view is not None and should_sync_action("replay"):
        view.add([flow])
    else:
        get_storage().add(flow)
    return {
        "original_flow_id": original.id,
        "new_flow_id": flow.id,
        "message": "Flow duplicated successfully. Use modify_and_send to modify and send.",
        "flow": summarize(flow),
    }


async def handle_replay_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run a replay tool. The arguments have been checked against its schema."""
    timeout = arguments.get("timeout", DEFAULT_TIMEOUT)
    if name == "replay_request":
        return await _replay_request(arguments, timeout)
    elif name == "send_request":
        return await _send_request(arguments, timeout)
    elif name == "modify_and_send":
        return await _modify_and_send(arguments, timeout)
    elif name == "duplicate_flow":
        return await _duplicate_flow(arguments)
    raise ToolError(f"Unknown tool: {name}")
