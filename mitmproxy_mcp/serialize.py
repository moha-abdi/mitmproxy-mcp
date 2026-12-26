"""Turns flows into the JSON that tools return."""

import asyncio
import base64
import re
from datetime import UTC, datetime
from typing import Any

from mitmproxy import contentviews, ctx, dns, http, tcp, udp
from mitmproxy.flow import Flow
from mitmproxy.net.http.headers import infer_content_encoding
from mitmproxy.utils import human, strutils

from .definitions import BODY_LIMIT
from .privacy import get_redaction_engine

# Larger binary bodies are nearly always media, and slow to decode.
_MAX_DECODED_SIZE = 1024 * 1024

# Links can have thousands of characters, and lists have up to 500 of them.
_URL_LIMIT = 500

# Redacting this much takes about 10 ms, which the proxy won't notice.
_REDACT_INLINE_SIZE = 50_000
# Some secrets can only be recognized by what comes after them.
_REDACT_AHEAD = 5000

_TEXT_TYPE = re.compile(
    r"text/|multipart/form-data"
    r"|application/(?:[\w.-]+\+)?(?:json|xml|javascript|x-www-form-urlencoded|graphql)",
    re.IGNORECASE,
)
_FORM = re.compile(
    r"""multipart/form-data\s*;.*?\bboundary="?(?P<boundary>[^\s";]+)""",
    re.IGNORECASE | re.DOTALL,
)
_CONTROL_CHARACTER = re.compile("[\0-\x08\x0e-\x1f]")
_NOT_TEXT = re.compile("[\udc80-\udcff]")  # The bytes that couldn't be decoded.
# Where to look for one. Binary data has them everywhere.
_START = 100_000

# What mitmproxy falls back to when it can't decode something.
_RAW_VIEWS = {None, "Raw", "Hex Dump", "Hex Stream"}


def format_time(timestamp: float | None) -> str | None:
    """In local time, as mitmproxy shows it to the user."""
    if timestamp is None:
        return None
    time = datetime.fromtimestamp(timestamp, UTC).astimezone()
    return time.isoformat(timespec="milliseconds")


def headers_to_dict(
    headers: http.Headers | None,
) -> dict[str, str | list[str]]:
    """Headers by name. One that is repeated, like Set-Cookie, gets a list."""
    result: dict[str, str | list[str]] = {}
    for name, value in headers.items(multi=True) if headers else ():
        earlier = result.get(name)
        if earlier is None:
            result[name] = value
        elif name.lower() == "cookie":
            # Browsers split this one over HTTP/2. It is still a single header.
            result[name] = f"{earlier}; {value}"
        elif isinstance(earlier, list):
            earlier.append(value)
        else:
            result[name] = [earlier, value]
    return result


# --- Bodies ------------------------------------------------------------------


def get_content(message: http.Message) -> bytes | None:
    """The decompressed body, or the body as it was sent if that is not possible."""
    try:
        return message.get_content(strict=False)
    except TypeError:  # Content-Encoding: rot13
        return message.raw_content


def _has_control_characters(content: bytes) -> bool:
    return _CONTROL_CHARACTER.search(content[:_START].decode("latin-1")) is not None


def _is_packed(message: http.Message, content: bytes) -> bool:
    """Whether a body is still compressed, because mitmproxy can't undo it."""
    try:
        message.get_content()
    except (ValueError, TypeError):
        # But some servers name a charset there.
        return _has_control_characters(content)
    return False


def without_files(message: http.Message, content: bytes) -> bytes:
    """A form with a placeholder for each file that isn't text.

    They would say nothing, and be up to six times as long when they are escaped.
    """
    form = _FORM.match(message.headers.get("content-type", ""))
    if form is None:
        return content
    delimiter = b"--" + form["boundary"].encode("utf-8", "surrogateescape")
    before, *parts = content.split(delimiter)
    for i, part in enumerate(parts):
        head, blank_line, data = part.partition(b"\r\n\r\n")
        if _has_control_characters(data):
            size = len(data.removesuffix(b"\r\n"))
            parts[i] = head + blank_line + b"<%d bytes of binary data>\r\n" % size
    return delimiter.join([before, *parts])


def declared_charset(content_type: str, body: bytes) -> str | None:
    """The charset that is given in the header, or in the text, such as with
    <meta charset="...">. None if there is none."""
    content_type = re.sub(r'["\s]', "", content_type.lower())
    charset = infer_content_encoding(content_type, body)
    if charset in ("utf8", "latin-1") and "charset=" not in content_type:
        return None  # It is only what mitmproxy assumes then.
    return charset


def get_text(message: http.Message, content: bytes) -> str | None:
    """The body as text, or None if it is binary data."""
    try:
        text = content.decode()
        if not _CONTROL_CHARACTER.search(text, 0, _START):
            return text
    except UnicodeDecodeError:
        pass
    content_type = message.headers.get("content-type", "")
    if not _TEXT_TYPE.match(content_type) or _is_packed(message, content):
        return None
    try:
        return content.decode(declared_charset(content_type, content) or "utf-8")
    except (LookupError, ValueError):
        return content.decode("utf-8", "surrogateescape")


def _decode_binary(message: Any, flow: Flow) -> tuple[str | None, str | None]:
    """Protobuf, gRPC, MessagePack and so on as text, and what it was decoded as."""
    try:
        data, _ = contentviews.get_data(message)
        metadata = contentviews.make_metadata(message, flow)
        if contentviews.registry.get_view(data or b"", metadata).name in _RAW_VIEWS:
            return None, None  # Before it makes a hex dump, which takes long.
        view = contentviews.prettify_message(message, flow)
    except Exception:  # Third-party viewers see hostile data here.
        return None, None
    if view.view_name in _RAW_VIEWS:
        return None, None
    return view.text, view.view_name


async def _redact(text: str) -> str:
    engine = get_redaction_engine()
    if engine is None:
        return text
    if len(text) <= _REDACT_INLINE_SIZE:
        return engine.redact_string(text)
    return await asyncio.to_thread(engine.redact_string, text)


def missing_body(message: http.Message, flow: Flow) -> str:
    """Why mitmproxy has no body for a message."""
    if message.timestamp_end is None:
        if flow.error:
            return "Incomplete: the connection failed."
        if not flow.live:
            return "Incomplete: the flow was saved before the body arrived."
        if not message.stream or ctx.options.store_streamed_bodies:
            return "Still arriving."
    return (
        "Not stored, because mitmproxy streamed it. Its store_streamed_bodies option "
        "keeps such bodies."
    )


async def describe_body(
    message: http.Message,
    flow: Flow,
    offset: int = 0,
    limit: int = BODY_LIMIT,
    encoding: str = "text",
) -> dict[str, Any]:
    """A body from `offset` on, its full size in bytes, and a note if needed.

    Secrets are hidden before the body is cut, because a secret can't be
    recognized without the name in front of it.
    """
    content = get_content(message)
    if content is None:
        note = missing_body(message, flow)
        return {"body": None, "body_size": None, "body_note": note}
    if limit == 0:
        return {"body": "", "body_size": len(content)}

    body: None | str | bytes
    notes = []
    if message.timestamp_end is None:
        notes.append("Incomplete: this is all that arrived.")
    if encoding == "base64":
        body = content
        if (engine := get_redaction_engine()) is not None:
            body = await asyncio.to_thread(engine.redact_bytes, content)
        unit = "Bytes"
    else:
        form = without_files(message, content)
        if form != content:
            notes.append(
                'Files are left out. Use body_encoding "base64" for the exact bytes.'
            )
        body = get_text(message, form)
        unit = "Characters"
        if body is None:
            content_type = message.headers.get("content-type", "unknown type")
            notes.append(f"Binary data ({content_type}).")
            if _is_packed(message, content):
                packed_as = message.headers.get("content-encoding", "")
                notes.append(f"Still compressed, as mitmproxy can't undo {packed_as}.")
            elif len(content) <= _MAX_DECODED_SIZE:
                body, decoded_as = _decode_binary(message, flow)
                if body is not None:
                    notes.append(f"Decoded as {decoded_as} by mitmproxy.")
            notes.append('Use body_encoding "base64" for the data itself.')
        if body is not None:
            body = await _redact(body)

    result: dict[str, Any] = {"body": None, "body_size": len(content)}
    if body is not None:
        end = offset + limit
        part = body[offset:end]
        if (
            isinstance(part, str)
            and _NOT_TEXT.search(part)
            and _CONTROL_CHARACTER.search(part)
        ):
            notes.append(
                "Some of it is binary data, which text can't show correctly. Use "
                'body_encoding "base64" for the exact bytes.'
            )
        if len(part) < len(body):
            notes.append(f"{unit} {offset} to {offset + len(part)} of {len(body)}.")
        if end < len(body):
            side = "request" if isinstance(message, http.Request) else "response"
            notes.append(f"Continue with get_flow_{side} and body_offset {end}.")
        result["body"] = (
            base64.b64encode(part).decode() if isinstance(part, bytes) else part
        )
    if notes:
        result["body_note"] = " ".join(notes)
    return result


async def message_text(message: Any, flow: Flow, limit: int) -> tuple[str, str | None]:
    """The start of a WebSocket, TCP or UDP message, and a note if there is more."""
    content: bytes = message.content
    text: str | None = None
    try:
        text = content.decode()
    except UnicodeDecodeError:
        pass
    else:
        # Some protocols end each text message with a control character.
        is_text = getattr(message, "is_text", False)
        if not is_text and _CONTROL_CHARACTER.search(text, 0, _START):
            text = None
    if text is None and len(content) <= _MAX_DECODED_SIZE:
        text, _ = _decode_binary(message, flow)
    start = limit + _REDACT_AHEAD
    if text is not None:
        note = f"Characters 0 to {limit} of {len(text)}." if len(text) > limit else None
    else:
        # Every byte becomes at least one character. Escaping all would take long.
        text = strutils.bytes_to_escaped_str(content[:start], keep_spacing=True)
        note = f"Only the first {limit} characters." if len(text) > limit else None
    return (await _redact(text[:start]))[:limit], note


# --- Flows -------------------------------------------------------------------


def shown_url(request: http.Request) -> str:
    """The URL with the name of the host, also if only its IP address was used.

    mitmproxy leaves out the brackets that IPv6 addresses need.
    """
    url, host = request.pretty_url, request.pretty_host
    return url.replace(host, f"[{host}]", 1) if ":" in host else url


def server_address(flow: Flow) -> str | None:
    address = flow.server_conn.peername or flow.server_conn.address
    return human.format_address(address) if address else None


def is_paused(flow: Flow) -> bool:
    """If mitmproxy waits for this flow to be resumed or dropped.

    `intercepted` alone also comes back with a flow from a file, or when one is
    reverted. And a DNS flow can go on after it was killed, when it isn't `live`.
    """
    resumed = flow._resume_event
    return flow.intercepted and (flow.live if resumed is None else not resumed.is_set())


def state(flow: Flow) -> str:
    if is_paused(flow):
        return "paused"
    if flow.error:
        return "failed"
    if _ended(flow) is not None:
        return "complete"
    return "in_progress" if flow.live else "incomplete"


def _started(flow: Flow) -> float:
    if isinstance(flow, dns.DNSFlow) and flow.request.timestamp:
        # One connection can carry many queries.
        return flow.request.timestamp
    return flow.timestamp_start


def _ended(flow: Flow) -> float | None:
    """When the last byte came in. None if that has not happened."""
    if isinstance(flow, http.HTTPFlow):
        if flow.websocket is not None:
            return flow.websocket.timestamp_end
        if flow.response is not None and flow.response.timestamp_end is not None:
            return flow.response.timestamp_end
    elif isinstance(flow, dns.DNSFlow):
        if flow.response is not None:
            return flow.response.timestamp
    elif isinstance(flow, (tcp.TCPFlow, udp.UDPFlow)):
        if not flow.live and flow.messages:
            return flow.messages[-1].timestamp
    return flow.error.timestamp if flow.error else None


def duration_ms(flow: Flow) -> float | None:
    started, ended = _started(flow), _ended(flow)
    if ended is None or ended < started:  # A DNS query can be sent again later.
        return None
    return round((ended - started) * 1000, 1)


def _annotations(flow: Flow) -> dict[str, Any]:
    """What only some flows have."""
    values = {
        "error": flow.error.msg if flow.error else None,
        "is_replay": flow.is_replay,
        "marked": flow.marked,
        "comment": flow.comment,
    }
    return {name: value for name, value in values.items() if value}


def _dns_answers(flow: dns.DNSFlow) -> list[Any]:
    if flow.response is None:
        return []
    return [answer.to_json()["data"] for answer in flow.response.answers]


def summarize(flow: Flow) -> dict[str, Any]:
    """One entry of a list of flows."""
    result: dict[str, Any] = {"id": flow.id, "type": flow.type}
    if isinstance(flow, http.HTTPFlow):
        request, response = flow.request, flow.response
        result["method"] = request.method
        result["url"] = url = shown_url(request)
        if len(url) > _URL_LIMIT:
            rest = len(url) - _URL_LIMIT
            result["url"] = f"{url[:_URL_LIMIT]} ... ({rest} more characters)"
        if request.pretty_host != request.host:
            result["server_address"] = server_address(flow)
        result["status_code"] = response.status_code if response else None
        if response is not None:
            if "content-type" in response.headers:
                result["content_type"] = response.headers["content-type"]
            if response.raw_content is not None:
                result["response_size"] = len(response.raw_content)
        if flow.websocket is not None:
            result["message_count"] = len(flow.websocket.messages)
    elif isinstance(flow, dns.DNSFlow):
        result["query"] = [question.to_json() for question in flow.request.questions]
        result["answers"] = _dns_answers(flow)
    elif isinstance(flow, (tcp.TCPFlow, udp.UDPFlow)):
        result["server_address"] = server_address(flow)
        result["message_count"] = len(flow.messages)
    result["timestamp"] = format_time(_started(flow))
    result["duration_ms"] = duration_ms(flow)
    result["state"] = state(flow)
    return result | _annotations(flow)


async def describe_request(flow: http.HTTPFlow, **body: Any) -> dict[str, Any]:
    """The request. `body` says which part of the body, as in describe_body()."""
    request = flow.request
    result = {
        "method": request.method,
        "url": shown_url(request),
        "http_version": request.http_version,
        "headers": headers_to_dict(request.headers),
        **await describe_body(request, flow, **body),
        "timestamp": format_time(request.timestamp_start),
    }
    if request.trailers:
        result["trailers"] = headers_to_dict(request.trailers)
    return result


async def describe_response(flow: http.HTTPFlow, **body: Any) -> dict[str, Any]:
    """The response. `body` says which part of the body, as in describe_body()."""
    response = flow.response
    assert response is not None
    result = {
        "status_code": response.status_code,
        "reason": response.reason,
        "http_version": response.http_version,
        "headers": headers_to_dict(response.headers),
        **await describe_body(response, flow, **body),
        "timestamp": format_time(response.timestamp_start),
    }
    if response.trailers:
        # Where gRPC puts its status.
        result["trailers"] = headers_to_dict(response.trailers)
    return result


async def describe(flow: Flow, **body: Any) -> dict[str, Any]:
    """Everything about a flow. `body` says how much of its bodies to include."""
    result: dict[str, Any] = {"id": flow.id, "type": flow.type, "state": state(flow)}
    if isinstance(flow, http.HTTPFlow):
        result["request"] = await describe_request(flow, **body)
        result["response"] = (
            await describe_response(flow, **body) if flow.response else None
        )
        if flow.websocket is not None:
            result["websocket"] = {
                "message_count": len(flow.websocket.messages),
                "close_code": flow.websocket.close_code,
                "close_reason": flow.websocket.close_reason,
            }
    elif isinstance(flow, dns.DNSFlow):
        result["request"] = flow.request.to_json()
        result["response"] = flow.response.to_json() if flow.response else None
    elif isinstance(flow, (tcp.TCPFlow, udp.UDPFlow)):
        result["message_count"] = len(flow.messages)
    result["timestamp_start"] = format_time(_started(flow))
    result["timestamp_end"] = format_time(_ended(flow))
    result["duration_ms"] = duration_ms(flow)
    result["server_address"] = server_address(flow)
    result["error"] = None
    return result | _annotations(flow)
