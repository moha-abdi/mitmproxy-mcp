"""Builds and changes HTTP messages from the arguments of a tool call.

What the model asks for is sent as it is written, so that tests with unusual paths,
headers and Host names are real tests. Only what would break the message is fixed or
refused.
"""

import base64
import binascii
import re
import time
from typing import Any, NamedTuple
from urllib.parse import quote, unquote

from mitmproxy import connection, http
from mitmproxy.net.http import status_codes
from mitmproxy.net.http.url import default_port, hostport, parse_authority
from mitmproxy.proxy.mode_specs import ProxyMode

from . import __version__
from .privacy import REDACTED, get_redaction_engine
from .serialize import declared_charset, get_content, missing_body
from .server import SERVER_NAME, ToolError

_URL = re.compile(
    r"(?P<scheme>https?)://(?P<authority>[^/?#]*)(?P<path>[^#]*)", re.IGNORECASE
)
_TOKEN = re.compile(r"[\w!#$%&'*+.^`|~-]+", re.ASCII)
_PLACEHOLDER = re.compile(r"(\[|%5B)REDACTED", re.IGNORECASE)
_LEFT_OUT_FILE = re.compile(r"<\d+ bytes of binary data>")
_CHARSET = re.compile(r"\s*;\s*charset\s*=[^;]*", re.IGNORECASE)


class Target(NamedTuple):
    """A URL in parts."""

    scheme: str
    host: str
    port: int
    path: str
    credentials: str
    """The "user:password" in front of the host, or an empty string."""


def parse_url(url: str) -> Target:
    match = _URL.match(url.strip())
    if match is None:
        raise ToolError(f"Not an http:// or https:// URL: {url}")
    scheme = match["scheme"].lower()
    credentials, _, authority = match["authority"].rpartition("@")
    try:
        host, port = parse_authority(authority, check=True)
        host = host.encode("idna").decode()
    except ValueError:
        raise ToolError(f"Invalid host or port in URL: {url}") from None

    path = match["path"]
    if not path.startswith("/"):
        path = f"/{path}"
    # These characters would break the request line. Anything else stays as it is:
    # /static/../../etc/passwd is not the same request as /etc/passwd.
    path = re.sub(r"[^!-~]+", lambda m: quote(m[0], errors="surrogateescape"), path)
    return Target(
        scheme, host, port or default_port(scheme) or 0, path, unquote(credentials)
    )


def authority(scheme: str, host: str, port: int) -> str:
    """Host and port as in a URL. IPv6 addresses need brackets there."""
    return hostport(scheme, f"[{host}]" if ":" in host else host, port)


# --- Building requests -------------------------------------------------------


def new_flow(arguments: dict[str, Any]) -> http.HTTPFlow:
    """A request that was never captured."""
    target = parse_url(arguments["url"])
    host = authority(*target[:3])
    now = time.time()
    request = http.Request(
        host=target.host,
        port=target.port,
        method=b"GET",
        scheme=target.scheme.encode(),
        authority=b"",
        path=target.path.encode(),
        http_version=b"HTTP/1.1",
        # Many servers refuse requests without the last two.
        headers=http.Headers(
            [
                (b"Host", host.encode()),
                (b"User-Agent", f"{SERVER_NAME}/{__version__}".encode()),
                (b"Accept", b"*/*"),
            ]
        ),
        content=b"",
        trailers=None,
        timestamp_start=now,
        timestamp_end=now,
    )
    edit_request(request, arguments)

    client = connection.Client(
        peername=("127.0.0.1", 0),
        sockname=("127.0.0.1", 0),
        alpn_offers=_alpn_offers(request),
    )
    flow = http.HTTPFlow(
        client, connection.Server(address=(request.host, request.port))
    )
    flow.request = request
    return flow


def copy_request(
    original: http.HTTPFlow, arguments: dict[str, Any] | None = None
) -> http.HTTPFlow:
    """The request of a flow in a new flow, with the changes in `arguments`."""
    arguments = arguments or {}
    if "body" not in arguments:
        require_body(original)

    # All header fields are kept as they are, including repeated and invalid ones.
    request, client = original.request.copy(), original.client_conn.copy()
    repair_request(request, client)
    edit_request(request, arguments)

    # For a request from a reverse proxy, mitmproxy would replace the Host header.
    client.proxy_mode = ProxyMode.parse("regular")
    server = connection.Server(address=(request.host, request.port))
    if _server(request) == _server(original.request):
        # Keep using HTTP/3 with a server that was reached that way.
        server.transport_protocol = original.server_conn.transport_protocol
        server.sni = original.server_conn.sni
    else:
        client.alpn_offers = _alpn_offers(request)
        client.sni = None

    flow = http.HTTPFlow(client, server)
    flow.request = request
    return flow


def repair_request(request: http.Request, client: connection.Client) -> None:
    """Make a request that comes from a browser's HAR file one that can be sent.

    HTTP/2 has special headers for the method, host and path. Browsers list them with
    the others in the file, and mitmproxy loads them as ordinary headers.
    """
    special = [name for name in request.headers if name.startswith(":")]
    if not special and request.http_version != "HTTP/2":
        return  # When it is captured, mitmproxy calls it HTTP/2.0.
    host = request.headers.get(":authority")
    for name in special:
        del request.headers[name]
    if "Host" not in request.headers:
        host = host or authority(request.scheme, request.host, request.port)
        request.headers.insert(0, "Host", host)
    # mitmproxy translates this if the server chooses HTTP/2.
    request.http_version = "HTTP/1.1"
    client.alpn_offers = _alpn_offers(request)


def _alpn_offers(request: http.Request) -> tuple[bytes, ...]:
    """What to offer a server when connecting with TLS.

    mitmproxy only uses HTTP/1 if this is empty. HTTP/2 has no Upgrade header, which
    WebSockets need.
    """
    return (b"http/1.1",) if "upgrade" in request.headers else (b"h2", b"http/1.1")


def require_body(flow: http.HTTPFlow) -> None:
    """Refuse to send a request without the body that it had."""
    if flow.request.raw_content is None:
        reason = missing_body(flow.request, flow)
        raise ToolError(f"The body of this request is not available. {reason}")


# --- Changing messages -------------------------------------------------------


def edit_request(request: http.Request, arguments: dict[str, Any]) -> None:
    """Apply `method`, `url`, `headers`, `remove_headers` and `body`."""
    if "method" in arguments:
        method = arguments["method"].upper()
        if not _TOKEN.fullmatch(method) or method == "CONNECT":
            raise ToolError(f"Invalid method: {arguments['method']}")
        request.method = method
    if "url" in arguments:
        _refuse_placeholder("url", arguments["url"])
        _change_url(request, parse_url(arguments["url"]))
    _edit_message(request, arguments)

    headers, body = request.headers, request.raw_content or b""
    has_length = "content-length" in headers or "transfer-encoding" in headers
    if arguments and not has_length:
        # Without either, servers take the body for the next request. Some also want
        # to be told that a request that usually has a body has none.
        if body or arguments.get("method", "").upper() in ("POST", "PUT", "PATCH"):
            headers["Content-Length"] = str(len(body))


def edit_response(
    response: http.Response, arguments: dict[str, Any], request: http.Request
) -> None:
    """Apply `status_code`, `headers`, `remove_headers` and `body`."""
    if "status_code" in arguments:
        response.status_code = arguments["status_code"]
        response.reason = status_codes.RESPONSES.get(response.status_code, "")
    _edit_message(response, arguments)

    status_code = response.status_code
    if status_code in (101, 204, 304) or request.method == "HEAD":
        # Clients would take a body for the next response.
        if arguments.get("body"):
            kind = request.method if request.method == "HEAD" else status_code
            raise ToolError(f"A {kind} response can't have a body.")
        if response.raw_content:
            response.raw_content = b""
            response.headers.pop("Content-Length", None)
            response.headers.pop("Transfer-Encoding", None)


def encode_body(
    arguments: dict[str, Any], message: http.Message | None = None
) -> bytes:
    """The bytes of `body`, for an HTTP message, or else for a WebSocket and so on."""
    body: str = arguments["body"]
    if arguments.get("body_encoding") == "base64":
        try:
            data = base64.b64decode(body, validate=True)
        except binascii.Error as e:
            raise ToolError(f"body is not valid base64: {e}") from None
        _refuse_placeholder("body", data.decode("latin-1"))
        return data

    _refuse_placeholder("body", body)
    if left_out := _LEFT_OUT_FILE.search(body):
        raise ToolError(
            f"The body contains {left_out[0]}, which only stands for a file. Get the "
            'body with body_encoding "base64", change that, and send it as base64.'
        )
    charset = "utf-8" if message is None else _charset(message, body)
    if charset in ("utf-8-sig", "utf-16", "utf-32"):
        body = body.removeprefix("\ufeff")  # These add it themselves.
    try:
        return body.encode(charset)
    except LookupError:
        pass  # Not a charset.
    except ValueError:
        if message is not None and charset != "utf-8":
            # The header has priority over what the text says about itself.
            kind = _CHARSET.sub("", message.headers.get("content-type", ""))
            message.headers["Content-Type"] = f"{kind}; charset=utf-8"
    return body.encode("utf-8", "surrogateescape")


def _charset(message: http.Message, body: str) -> str:
    """The charset in which `body` will be read, as the new body of a message."""
    content_type = message.headers.get("content-type", "")
    # Without a byte order mark, which would have priority over the header.
    data = body.removeprefix("\ufeff").encode("utf-8", "replace")
    declared = declared_charset(content_type, data)
    if declared is None and content_type.lower().startswith("text/"):
        try:
            (get_content(message) or b"").decode()
        except UnicodeDecodeError:
            return "latin-1"  # As the old body was read.
    return declared or "utf-8"


def missing_headers(message: http.Message, arguments: dict[str, Any]) -> list[str]:
    """Those of `remove_headers` that are not there, because of a typo for example."""
    return [
        name
        for name in arguments.get("remove_headers", ())
        if name not in message.headers
        and not (name.lower() == "host" and getattr(message, "host_header", None))
    ]


def _edit_message(message: http.Message, arguments: dict[str, Any]) -> None:
    for name in arguments.get("remove_headers", ()):
        if name.lower() == "host" and isinstance(message, http.Request):
            message.host_header = None
        message.headers.pop(name, None)

    for name, value in arguments.get("headers", {}).items():
        if not _TOKEN.fullmatch(name):
            raise ToolError(f"Invalid header name: {name!r}")
        values: list[str] = value if isinstance(value, list) else [value]
        for text in values:
            if re.search(r"[\r\n\0]", text):
                raise ToolError(f"The value of header {name} contains a line break")
            _refuse_placeholder(f"header {name}", text)
        if name.lower() == "content-length":
            continue  # It is set below. A copied one would be wrong for a new body.
        if (
            name.lower() == "host"
            and isinstance(message, http.Request)
            and len(values) == 1
        ):
            message.host_header = values[0]
        else:
            message.headers.set_all(name, values)

    if "body" in arguments:
        body = encode_body(arguments, message)
        try:
            # Compresses the body if the headers say so, and sets Content-Length.
            message.content = body
        except TypeError:  # Content-Encoding: UTF-8
            del message.headers["Content-Encoding"]
            message.content = body


def _change_url(request: http.Request, target: Target) -> None:
    # The path of a request to an IP address can be changed without losing the name
    # of the server, which is only in the Host header.
    scheme, host, port = target[:3]
    if (scheme, host.lower(), port) not in (_server(request), _shown_server(request)):
        request.scheme, request.host, request.port = scheme, host, port
        request.host_header = authority(scheme, host, port)
    request.path = target.path
    if target.credentials:
        encoded = base64.b64encode(target.credentials.encode()).decode()
        request.headers["Authorization"] = f"Basic {encoded}"


def _server(request: http.Request) -> tuple[str, str, int]:
    """Where a request goes."""
    return request.scheme, request.host.lower(), request.port


def _shown_server(request: http.Request) -> tuple[str, str, int]:
    """Where it goes according to its Host header, as in the URL that tools show."""
    host, port = parse_authority(request.host_header or "", check=False)
    return request.scheme, host.lower(), port or default_port(request.scheme) or 0


def _refuse_placeholder(place: str, text: str) -> None:
    """A model that copies what redaction left over would send it as the secret."""
    if get_redaction_engine() is not None and _PLACEHOLDER.search(text):
        raise ToolError(
            f"The {place} contains {REDACTED}, which only stands for a secret that "
            "redaction hides from you. modify_and_send and resume_flow use the real "
            f"value if you leave out the whole {place}. Don't remove just the secret, "
            "or the request is sent without it. If you can't do without a change "
            "here, ask the user."
        )
