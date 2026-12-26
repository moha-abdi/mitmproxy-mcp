"""MCP tools for controlling mitmproxy request/response interception."""

import asyncio
from typing import Any

from mitmproxy import ctx, dns, exceptions, flowfilter, http, tcp, udp
from mitmproxy.connection import ConnectionState
from mitmproxy.flow import Flow

from ..edit import edit_request, edit_response, encode_body, missing_headers
from ..serialize import is_paused, summarize
from ..server import ToolError
from ..storage import get_storage
from ..view_sync import notify_updated
from .common import check_filter, find_flow

# Which arguments of resume_flow make sense, by where the flow is paused.
_EDITS = {
    "request": {"method", "url", "headers", "remove_headers", "body"},
    "response": {"status_code", "headers", "remove_headers", "body"},
    "message": {"body"},
}


def _paused_message(flow: Flow) -> Any:
    """The WebSocket, TCP or UDP message that is paused. None for other flows."""
    source: Any = flow.websocket if isinstance(flow, http.HTTPFlow) else flow
    messages = getattr(source, "messages", None)
    return messages[-1] if messages else None


def _paused_at(flow: Flow) -> str:
    if _paused_message(flow) is not None:
        return "message"
    if isinstance(flow, (http.HTTPFlow, dns.DNSFlow)) and flow.response is not None:
        return "response"
    return "request"


def _already_sent(flow: Flow) -> bool:
    """If mitmproxy streams what is paused, and so has passed it on as it arrived."""
    if not isinstance(flow, http.HTTPFlow) or _paused_message(flow) is not None:
        return False
    paused = flow.response or flow.request
    # Without a body there is nothing to stream, and mitmproxy waits as usual.
    return bool(paused.stream) and paused.raw_content != b""


def _receiver_is_gone(flow: Flow) -> bool:
    """If the paused message can't be delivered any more."""
    message = _paused_message(flow)
    if message is None:
        return False
    receiver = flow.server_conn if message.from_client else flow.client_conn
    if isinstance(flow, tcp.TCPFlow):
        # A client may close its side first and still wait for the answer.
        return receiver.state is ConnectionState.CLOSED
    return not receiver.connected


def _find_paused(flow_id: str) -> Flow:
    flow = find_flow(flow_id)
    if not is_paused(flow):
        raise ToolError(f"Flow is not intercepted: {flow_id}")
    return flow


def _set_intercept_filter(expression: str) -> dict[str, Any]:
    note = check_filter(expression)
    previous = ctx.options.intercept or ""
    try:
        ctx.options.update(intercept=expression or None)
    except exceptions.OptionsError as e:
        raise ToolError(f"Invalid filter syntax: {expression} ({e})") from None

    result = {
        "status": "success",
        "filter": expression,
        # mitmproxy says how it understood the filter.
        "message": f"Pauses: {flowfilter.parse(expression)}"
        if expression
        else "Interception disabled",
    }
    notes = [note] if note else []
    if previous and expression and previous != expression:
        result["previous_filter"] = previous
        notes.append(
            "There was another filter before, maybe the user's. When you are done, "
            "set that again instead of an empty one."
        )
    if not expression and (paused := len(get_storage().paused())):
        notes.append(
            f"{paused} flows are still paused, and their clients wait. "
            "Use resume_flow, resume_all or drop_flow."
        )
    if notes:
        result["note"] = " ".join(notes)
    return result


def _edit(flow: Flow, arguments: dict[str, Any]) -> None:
    """Change what is paused. If one of the arguments is wrong, nothing changes."""
    request = response = content = None
    if _paused_message(flow) is not None:
        content = encode_body(arguments)
    elif isinstance(flow, http.HTTPFlow) and flow.response is not None:
        response = flow.response.copy()
        edit_response(response, arguments, flow.request)
    elif isinstance(flow, http.HTTPFlow):
        request = flow.request.copy()
        edit_request(request, arguments)

    flow.backup()  # What the user gets back by reverting the flow in the UI.
    if content is not None:
        _paused_message(flow).content = content
    elif isinstance(flow, http.HTTPFlow):
        flow.request = request or flow.request
        flow.response = response or flow.response


async def _let_go(flows: list[Flow]) -> dict[str, str]:
    """Resume flows. Returns the IDs of those that got no further, and why."""
    failed = {
        flow.id: "The other side has closed the connection."
        for flow in flows
        if _receiver_is_gone(flow)
    }
    # These have arrived already, so it doesn't matter if the connection is closed.
    delivered = {flow.id for flow in flows if _already_sent(flow)}
    for flow in flows:
        flow.resume()
    notify_updated(*flows)

    # Only now mitmproxy notices that a client is gone, which takes it a moment.
    for _ in range(10):
        await asyncio.sleep(0)
    for flow in flows:
        if flow.error and flow.id not in delivered:
            failed[flow.id] = flow.error.msg
    return failed


async def _resume(flow: Flow, arguments: dict[str, Any]) -> dict[str, Any]:
    paused_at = _paused_at(flow)
    edits = arguments.keys() - {"flow_id", "body_encoding"}
    missing: list[str] = []
    if edits:
        impossible = edits - _EDITS[paused_at]
        if impossible or isinstance(flow, dns.DNSFlow):
            names = ", ".join(sorted(impossible or edits))
            raise ToolError(
                f"Can't change {names}: this {flow.type.upper()} flow is paused at its "
                f"{paused_at}. It is still paused."
            )
        if _already_sent(flow):
            raise ToolError(
                f"Can't change this {paused_at}: mitmproxy streams it, so it was sent "
                "on as it arrived. It is still paused."
            )
        if isinstance(flow, http.HTTPFlow):
            missing = missing_headers(flow.response or flow.request, arguments)
        _edit(flow, arguments)

    failed = await _let_go([flow])
    if failed:
        raise ToolError(f"Resumed, but it got no further: {failed[flow.id]}")
    result: dict[str, Any] = {
        "status": "success",
        "flow_id": flow.id,
        "message": "Flow resumed",
        "paused_at": paused_at,
    }
    if edits:
        result["changed"] = sorted(edits)
    if missing:
        result["headers_not_found"] = missing
    if paused_at == "request" and ctx.options.intercept_active:
        result["note"] = (
            "It is paused again at its response if that matches the filter."
        )
    return result


def _drop(flow: Flow) -> dict[str, Any]:
    message = _paused_message(flow)
    already_sent = _already_sent(flow)
    if message is None:
        if isinstance(flow, dns.DNSFlow):
            flow.response = None
        # Resumed first, because mitmproxy leaves the client of a paused flow waiting
        # when it is killed. Nothing can run between the two.
        flow.resume()
        if flow.killable:
            flow.kill()
        text = "Flow dropped/killed"
        if already_sent:
            text += ". mitmproxy streams its body, so that had already been sent on."
    else:
        if isinstance(flow, http.HTTPFlow):
            message.drop()
        else:
            message.content = b""
        flow.resume()
        text = "Message dropped. The connection stays open."
        if isinstance(flow, udp.UDPFlow):
            text += " mitmproxy sends an empty packet in its place."
    notify_updated(flow)
    return {"status": "success", "flow_id": flow.id, "message": text}


async def handle_intercept_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run an interception tool. The arguments have been checked against its schema."""
    if name == "set_intercept_filter":
        return _set_intercept_filter(arguments["filter"].strip())

    elif name == "get_intercepted_flows":
        paused = get_storage().paused()
        return {
            "count": len(paused),
            "current_filter": ctx.options.intercept,
            "intercept_active": ctx.options.intercept_active,
            "flows": [
                {**summarize(flow), "intercepted": True, "paused_at": _paused_at(flow)}
                for flow in paused
            ],
        }

    elif name == "resume_flow":
        return await _resume(_find_paused(arguments["flow_id"]), arguments)

    elif name == "resume_all":
        paused = get_storage().paused()
        at_request = any(_paused_at(flow) == "request" for flow in paused)
        failed = await _let_go(paused)
        result: dict[str, Any] = {
            "status": "success",
            "resumed_count": len(paused),
            "resumed_flow_ids": [flow.id for flow in paused],
            "message": f"Resumed {len(paused)} flows",
        }
        if at_request and ctx.options.intercept_active:
            result["note"] = (
                "The filter is still active. It pauses these again at their responses "
                "if they match, and new flows."
            )
        if failed:
            result["message"] += f", but {len(failed)} of them got no further"
            result["failed"] = failed
        return result

    elif name == "drop_flow":
        return _drop(_find_paused(arguments["flow_id"]))

    raise ToolError(f"Unknown tool: {name}")
