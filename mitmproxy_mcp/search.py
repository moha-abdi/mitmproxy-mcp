"""Regex search through captured flows.

The pattern comes from a model and the text from the network, so a match can take
minutes, and all traffic runs through this event loop. Python's `re` can't be
interrupted. The `regex` package can, and it lets other threads run meanwhile.
"""

import asyncio
import time
from collections.abc import Callable
from typing import Any, NamedTuple

import regex
from mitmproxy import dns, http, tcp, udp
from mitmproxy.flow import Flow

from .privacy import get_redaction_engine
from .serialize import (
    get_content,
    get_text,
    server_address,
    shown_url,
    without_files,
)
from .server import ToolError, clean

# How long one tool call may spend on searching, and then on showing what it found.
TIME_LIMIT = 5.0

# Larger bodies would take too long to decode.
MAX_BODY_SIZE = 5 * 1024 * 1024

_FLAGS = regex.IGNORECASE | regex.MULTILINE

# How much text to show around a match.
_CONTEXT = 80
_MAX_SHOWN = 200

Texts = dict[str, str | list[bytes]]
"""What can be searched in a flow, by where it is. For messages, their contents."""


class Match(NamedTuple):
    flow: Flow
    place: str


def address(flow: Flow) -> Texts:
    """The URL, or what comes closest to one."""
    return {"address": _address(flow)}


def _address(flow: Flow) -> str:
    if isinstance(flow, http.HTTPFlow):
        # These differ if the client looked up the host and only sent an IP address.
        lines = [shown_url(flow.request), flow.request.url]
    elif isinstance(flow, dns.DNSFlow):
        lines = [question.name for question in flow.request.questions]
    else:
        lines = [server_address(flow) or ""]
    return clean("\n".join(lines))


def headers(flow: Flow) -> Texts:
    """Everything except bodies and messages."""
    if isinstance(flow, http.HTTPFlow):
        request, response = flow.request, flow.response
        texts = {
            "request": [
                request.method,
                _address(flow),
                *_header_lines(request.headers, request.trailers),
            ]
        }
        if response is not None:
            texts["response"] = [
                f"{response.status_code} {response.reason}",
                *_header_lines(response.headers, response.trailers),
            ]
        return {place: clean("\n".join(lines)) for place, lines in texts.items()}
    if isinstance(flow, dns.DNSFlow):
        result: Texts = {"request": str(flow.request.to_json())}
        if flow.response is not None:
            result["response"] = str(flow.response.to_json())
        return result
    return address(flow)


def everything(flow: Flow) -> Texts:
    texts = headers(flow)
    messages: Any = []
    if isinstance(flow, http.HTTPFlow):
        texts["request_body"] = _body(flow.request)
        if flow.response is not None:
            texts["response_body"] = _body(flow.response)
        if flow.websocket is not None:
            messages = flow.websocket.messages
    elif isinstance(flow, (tcp.TCPFlow, udp.UDPFlow)):
        messages = flow.messages
    if messages:
        texts["messages"] = [message.content for message in messages]
    return texts


def _header_lines(*parts: http.Headers | None) -> list[str]:
    return [
        f"{name}: {value}"
        for part in parts
        if part
        for name, value in part.items(multi=True)
    ]


def _body(message: http.Message) -> str:
    if len(message.raw_content or b"") > MAX_BODY_SIZE:
        return ""
    content = get_content(message) or b""
    if len(content) > MAX_BODY_SIZE:
        return ""
    text = get_text(message, without_files(message, content))
    # The strings in protobuf and the like can be found this way too.
    return content.decode("latin-1") if text is None else clean(text)


def _joined(text: str | list[bytes]) -> str:
    """Takes a while for a connection with many messages."""
    if isinstance(text, str):
        return text
    messages = []
    for content in text:
        try:
            messages.append(content.decode())
        except UnicodeDecodeError:
            messages.append(content.decode("latin-1"))
    return "\n".join(messages)


class Search:
    """One regex search. All of its steps share a time limit."""

    def __init__(self, pattern: str) -> None:
        try:
            self._pattern = regex.compile(pattern, _FLAGS)
        except regex.error as e:
            raise ToolError(f"Invalid regex {pattern!r}: {e}") from None
        self._deadline = time.monotonic() + TIME_LIMIT

        self.note: str | None = None
        """What the model should know, such as that time ran out."""

    async def run(
        self, flows: list[Flow], texts_of: Callable[[Flow], Texts]
    ) -> list[Match]:
        """The flows of which any text matches."""
        matches = await self._run(flows, texts_of)
        literal = regex.escape(self._pattern.pattern, literal_spaces=True)
        if matches or self.note is not None or literal == self._pattern.pattern:
            return matches
        # It can also be a URL that was copied, where "?" is not meant as a regex.
        self._pattern = regex.compile(literal, _FLAGS)
        matches = await self._run(flows, texts_of)
        self.note = (
            "As a regex, the pattern matches nothing. These contain exactly this text."
            if matches
            else None
        )
        return matches

    async def _run(
        self, flows: list[Flow], texts_of: Callable[[Flow], Texts]
    ) -> list[Match]:
        matches: list[Match] = []
        done = 0
        while done < len(flows):
            # Flows can only be read in this thread. Do so in steps, so that the
            # proxy is never held up for long.
            texts: list[Texts] = []
            step_ends = time.monotonic() + 0.01
            while done + len(texts) < len(flows) and time.monotonic() < step_ends:
                texts.append(texts_of(flows[done + len(texts)]))
            places = await asyncio.to_thread(self._matching_places, texts)
            matches += [
                Match(flow, place)
                for flow, place in zip(flows[done:], places)
                if place is not None
            ]
            done += len(places)
            if len(places) < len(texts):
                self.note = (
                    f"Stopped after {TIME_LIMIT:g} seconds: only the newest {done} of "
                    f"{len(flows)} flows were searched. Use a simpler pattern."
                )
                break
        return matches

    async def show(
        self, matches: list[Match], texts_of: Callable[[Flow], Texts]
    ) -> list[dict[str, Any]]:
        """Where each flow matched, and the text around it."""
        # Redaction needs much longer for a long body than the search itself.
        self._deadline = time.monotonic() + TIME_LIMIT
        shown: list[dict[str, Any]] = []
        for match in matches:
            if time.monotonic() > self._deadline:
                self.note = (
                    f"{self.note or ''} The text is only shown for the first "
                    f"{len(shown)} matches, because this takes long."
                ).strip()
                break
            shown.append(await self._show(match, texts_of))
        return shown + [{"in": match.place} for match in matches[len(shown) :]]

    async def _show(
        self, match: Match, texts_of: Callable[[Flow], Texts]
    ) -> dict[str, Any]:
        result: dict[str, Any] = {"in": match.place}
        # A replay takes away the response, which can happen at any time.
        message = getattr(match.flow, match.place.removesuffix("_body"), None)
        found_in = texts_of(match.flow).get(match.place, "")
        try:
            if isinstance(found_in, list):
                index = await asyncio.to_thread(self._first_message, found_in)
                if index is not None:
                    result["message_index"] = index
                    found_in = found_in[index : index + 1]
            text = await asyncio.to_thread(_joined, found_in)
            engine = get_redaction_engine()
            if engine is not None:
                # Before cutting, as a secret is only recognized by the name before it.
                text = await asyncio.to_thread(engine.redact_string, text)
            found = await asyncio.to_thread(self._find, text)
        except TimeoutError:
            return result
        if found is None:
            if engine is not None:
                result["note"] = "What matched is a secret that redaction hides."
            return result

        start, end = found
        if match.place.endswith("_body") and message is not None:
            result["body_offset"] = start
            if get_text(message, get_content(message) or b"") is None:
                # Read as text, this body looks different.
                result["body_encoding"] = "base64"
        end = min(end, start + _MAX_SHOWN) + _CONTEXT
        result["text"] = text[max(start - _CONTEXT, 0) : end]
        return result

    def _find(self, text: str) -> tuple[int, int] | None:
        # A timeout of 0 would always be over, even for the last short text.
        time_left = max(self._deadline - time.monotonic(), 0.001)
        found = self._pattern.search(text, timeout=time_left)
        return found.span() if found else None

    def _first_message(self, contents: list[bytes]) -> int | None:
        """Which message matches first. None if only several together do."""
        matching = (i for i, c in enumerate(contents) if self._find(_joined([c])))
        return next(matching, None)

    def _matching_places(self, batch: list[Texts]) -> list[str | None]:
        """Where each flow matches first. Ends early if time runs out."""
        places: list[str | None] = []
        for texts in batch:
            try:
                matching = (p for p, text in texts.items() if self._find(_joined(text)))
                places.append(next(matching, None))
            except TimeoutError:
                break
        return places
