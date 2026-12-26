"""HAR (HTTP Archive) export."""

import asyncio
import base64
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from mitmproxy import http
from mitmproxy.addons.savehar import SaveHar
from mitmproxy.connection import Server
from mitmproxy.net import encoding
from mitmproxy.net.http.headers import infer_content_encoding

from . import __version__
from .privacy import RedactionEngine, get_redaction_engine
from .registry import give_to_sudo_user
from .serialize import get_content, get_text, shown_url
from .server import SERVER_NAME, clean

logger = logging.getLogger(__name__)

# The values of Content-Encoding that mitmproxy knows.
_ENCODINGS = {"", "none", "identity", "gzip", "deflate", "deflateraw", "br", "zstd"}


async def save_har(flows: list[http.HTTPFlow]) -> tuple[Path, list[str]]:
    """Write flows to a new temporary file that only this user can read.

    Also returns the IDs of flows that mitmproxy could not convert.
    """
    creator = json.dumps({"name": SERVER_NAME, "version": __version__})
    exporter = SaveHar()
    servers_seen: set[Server] = set()
    failed: list[str] = []
    separator = "\n"

    descriptor, name = tempfile.mkstemp(prefix="mitmproxy-", suffix=".har")
    path = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(
                f'{{"log": {{"version": "1.2", "creator": {creator}, "entries": ['
            )
            # One flow at a time and in a thread, so that traffic keeps moving.
            for flow in flows:
                try:
                    entry = exporter.flow_entry(flow, servers_seen)
                    entry["request"]["url"] = shown_url(flow.request)
                    _complete_request(entry["request"], flow.request)
                    if flow.response is not None:
                        _fix_body(entry["response"]["content"], flow.response)
                    text = await asyncio.to_thread(_to_json, entry)
                except Exception as e:  # For example Content-Encoding: rot13
                    logger.debug("could not export flow %s: %r", flow.id, e)
                    failed.append(flow.id)
                    continue
                file.write(separator + text)
                separator = ",\n"
            file.write("\n]}}\n")
        give_to_sudo_user(path)
    except BaseException:
        path.unlink()
        raise
    return path, failed


def _complete_request(entry: dict[str, Any], request: http.Request) -> None:
    """SaveHar leaves out the host that HTTP/2 doesn't have in a header, and bodies
    unless the method is POST, PUT or PATCH.
    """
    if request.authority and "Host" not in request.headers:
        entry["headers"].insert(0, {"name": "Host", "value": request.authority})
    if request.raw_content and "postData" not in entry:
        entry["postData"] = {
            "mimeType": request.headers.get("content-type", ""),
            "text": request.get_text(strict=False),
            "params": [],
        }


def _fix_body(content: dict[str, Any], response: http.Response) -> None:
    """SaveHar takes a PDF for text, because it only looks at the first 100 bytes,
    and text without a declared charset for Latin-1.
    """
    if "encoding" in content:
        return
    body = get_content(response) or b""
    text = get_text(response, body)
    if text is not None and _loads_as(text, response, body):
        content["text"] = text
    else:
        content.update(text=base64.b64encode(body).decode(), encoding="base64")


def _loads_as(text: str, response: http.Response, body: bytes) -> bool:
    """Whether mitmproxy gets the same body again when it loads the file."""
    charset = infer_content_encoding(response.headers.get("content-type", ""))
    try:
        return encoding.encode(text, charset) == body
    except ValueError:
        return text.encode("utf-8", "surrogateescape") == body


def _to_json(entry: dict[str, Any]) -> str:
    engine = get_redaction_engine()
    if engine is not None:
        entry = _redact(engine, entry)

    # mitmproxy can't load a file with invalid characters in these. Elsewhere they
    # are fine, and stand for the exact bytes of a binary request body.
    entry["request"]["url"] = clean(entry["request"]["url"])
    # Nor one with a response that it can't compress again.
    response = entry["response"]
    response["headers"] = [
        header
        for header in response["headers"]
        if header["name"].lower() != "content-encoding"
        or header["value"].lower() in _ENCODINGS
    ]
    for header in entry["request"]["headers"] + entry["response"]["headers"]:
        header.update(name=clean(header["name"]), value=clean(header["value"]))
    return json.dumps(entry)


def _redact(engine: RedactionEngine, entry: dict[str, Any]) -> dict[str, Any]:
    content = entry["response"]["content"]
    if content.get("encoding") == "base64":
        content["text"] = _redact_base64(engine, content["text"])
    for message in entry.get("_webSocketMessages", []):
        if message["opcode"] == 2:
            message["data"] = _redact_base64(engine, message["data"])

    sent = entry["request"].get("postData", {}).pop("text", None)
    entry = engine.redact(entry)
    if sent is not None:
        entry["request"]["postData"]["text"] = _redact_sent(engine, sent)
    return entry


def _redact_sent(engine: RedactionEngine, body: str) -> str:
    """The body of a request is always a string, even if it is binary data."""
    try:
        return engine.redact_bytes(body.encode("latin-1")).decode("latin-1")
    except UnicodeEncodeError:
        data = body.encode("utf-8", "surrogateescape")
        return engine.redact_bytes(data).decode("utf-8", "surrogateescape")


def _redact_base64(engine: RedactionEngine, data: str) -> str:
    return base64.b64encode(engine.redact_bytes(base64.b64decode(data))).decode()
