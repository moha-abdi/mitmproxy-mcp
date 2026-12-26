"""Sends requests through mitmproxy's own proxy engine.

mitmproxy's replay command does the same, so options, scripts, client certificates and
upstream proxies apply as they do to other traffic. But that command sends one request
at a time, has no time limit, and doesn't tell when a response is complete.
"""

import asyncio
import ipaddress

import anyio
from mitmproxy import ctx, exceptions, http
from mitmproxy.addonmanager import safecall
from mitmproxy.addons.clientplayback import ReplayHandler
from mitmproxy.flow import Error
from mitmproxy.proxy import commands, events
from mitmproxy.proxy.layers.http import HttpRequestHeadersHook, HttpStream
from mitmproxy.proxy.mode_specs import ProxyMode

from .edit import authority, repair_request, require_body
from .server import ToolError
from .storage import get_storage
from .view_sync import get_view, notify_updated, should_sync_action

# How long the engine may take to stop after its connection is closed.
_GRACE = 5.0


async def send(flow: http.HTTPFlow, timeout: float) -> None:
    """Send the request of a new flow and wait for the whole response.

    Then the flow has a response or an error. It has both if the response broke off or
    did not end in time. Its body is the part that arrived.
    """
    show = should_sync_action("replay")
    if not show:
        get_storage().add(flow)
    await _Exchange(flow, show).run(timeout)


async def replay(flow: http.HTTPFlow, timeout: float) -> str | None:
    """Send a captured request again. The new response replaces the captured one.

    If there is no response at all, the flow is left as it was and the reason is
    returned.
    """
    require_body(flow)
    refusal = ctx.master.addons.get("clientplayback").check(flow)
    if refusal is not None:
        raise ToolError(f"{refusal} Use modify_and_send to send a copy of it.")

    before = flow.get_state()
    flow.backup()  # What the user gets back by reverting the flow in the UI.
    repair_request(flow.request, flow.client_conn)
    flow.response = flow.error = None
    exchange = _Exchange(flow, show=True)
    failure = None
    try:
        await exchange.run(timeout)
    finally:
        if flow.response is None:
            failure = flow.error.msg if flow.error else "No response."
            # The user may have changed these two meanwhile.
            flow.set_state(before | {"comment": flow.comment, "marked": flow.marked})
            notify_updated(flow)
    return failure


class _Exchange(ReplayHandler):
    """One request and its response.

    `show` says whether the flow appears in the view.
    """

    def __init__(self, flow: http.HTTPFlow, show: bool) -> None:
        request = flow.request
        mode = ctx.options.mode[0] if ctx.options.mode else ""
        upstream = mode.startswith("upstream:")
        if not (request.is_http2 or request.is_http3):
            # Only an upstream proxy gets the whole URL in the request line.
            whole_url = upstream and request.scheme == "http"
            request.authority = (
                authority("http", request.host, request.port) if whole_url else ""
            )
        flow.is_replay = "request"

        super().__init__(flow, ctx.options)
        if upstream:
            # The HTTP layer relies on this, and the addon that sends upstream_auth.
            # `client` is a copy of the one that the flow has.
            self.client.proxy_mode = ProxyMode.parse(mode)
            flow.client_conn.proxy_mode = self.client.proxy_mode
        self.layer.context.server.sni = _server_name(flow)
        self._show = show
        self._stream: HttpStream | None = None
        self._abandoned = False

    async def run(self, timeout: float) -> None:
        problem = "The tool call was cancelled."
        try:
            async with asyncio.timeout(timeout):
                await self.server_event(events.Start())
                self._stream = self.layer.streams.get(1)
                await self.done.wait()
        except TimeoutError:
            if self.flow.response is None:
                problem = f"No response within {timeout:g} seconds."
            else:
                problem = f"The response did not end within {timeout:g} seconds."
        finally:
            # The MCP SDK cancels a call by cancelling everything that it awaits.
            with anyio.CancelScope(shield=True):
                await self._clean_up(problem)

    async def _clean_up(self, problem: str) -> None:
        flow = self.flow
        aborted = not self.done.is_set()
        if aborted:
            await self._abort()
        for timer in self.wakeup_timer:
            timer.cancel()

        # The last event comes just before the engine lets go of the flow.
        for _ in range(100):
            if not flow.live:
                break
            await asyncio.sleep(0)
        flow.live = False

        if aborted:
            flow.error = Error(problem)
            if flow.response is not None:
                # The end of the connection can also be the regular end of a body.
                flow.response.timestamp_end = None
        if flow.response is not None and flow.error is not None and self._stream:
            if flow.response.raw_content is None:
                partial_body = bytes(self._stream.response_body_buf)
                flow.response.raw_content = partial_body or None
        if flow.error is not None:
            notify_updated(flow)

    async def _abort(self) -> None:
        """Close the connection, and make sure that nothing is sent later."""
        self.flow.resume()
        if self.flow.killable:
            self.flow.kill()
        for transport in list(self.transports.values()):
            if transport.handler is not None:
                transport.handler.cancel("aborted")
        try:
            async with asyncio.timeout(_GRACE):
                await self.done.wait()
        except TimeoutError:
            # A script of the user is still busy with the request.
            self._abandoned = True

    async def server_event(self, event: events.Event) -> None:
        if not self._abandoned:
            await super().server_event(event)

    async def handle_hook(self, hook: commands.StartHook) -> None:
        if self._show or not isinstance(hook, HttpRequestHeadersHook):
            await super().handle_hook(hook)
            return
        # This is when the view adds a flow. Later events about a flow that it doesn't
        # have are ignored.
        view, addons = get_view(), ctx.master.addons
        try:
            for addon in addons.chain:
                if addon is not view:
                    with safecall():
                        await addons.invoke_addon(addon, hook)
        except exceptions.AddonHalt:
            pass
        await hook.flow.wait_for_resume()


def _server_name(flow: http.HTTPFlow) -> str:
    """The name to ask the server for when connecting with TLS.

    mitmproxy uses the Host header, but that may be changed to see how a server reacts.
    """
    host, server = flow.request.host, flow.server_conn
    if server.sni and server.address == (host, flow.request.port):
        return server.sni  # As when it was captured.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return flow.client_conn.sni or flow.request.pretty_host
