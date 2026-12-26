"""The flows that the MCP tools work with."""

from mitmproxy import http
from mitmproxy.flow import Flow

from .serialize import is_paused, state
from .view_sync import get_view, should_sync_action


class FlowStorage:
    """Finds the flows that tools ask for.

    mitmproxy and mitmweb keep every flow in their view, so flows are read from
    there and the tools always see what the user sees. Only flows that no view
    has are stored here:

    - All flows in mitmdump. The oldest are dropped when there are too many.
    - Flows that a tool made, if mcp_view_sync_actions keeps them out of the view.

    Not thread-safe. Tools and addon hooks all run in mitmproxy's event loop.
    """

    def __init__(self, max_flows: int = 1000) -> None:
        """`max_flows` is how many flows to store here. A view has no limit."""
        self._flows: dict[str, Flow] = {}
        self._max_flows = max_flows
        # Every paused flow has a client waiting for it, so these are never dropped.
        self._paused: dict[str, Flow] = {}
        # Flows that clear() removed for the tools, but not from the view.
        self._hidden: set[str] = set()

    def add(self, flow: Flow) -> None:
        """Store a flow, and drop the oldest one if there are too many."""
        self._flows[flow.id] = flow
        self._drop_oldest()

    def updated(self, flow: Flow) -> None:
        """Something happened to a flow that mitmproxy handles."""
        if is_paused(flow):
            self._paused[flow.id] = flow
        else:
            self._paused.pop(flow.id, None)

        if isinstance(flow, http.HTTPFlow) and flow.request.method == "CONNECT":
            return  # Only opens a tunnel. The requests in it get their own flows.
        if get_view() is None:
            self.add(flow)

    def get(self, flow_id: str) -> Flow | None:
        if flow_id in self._paused:
            return self._paused[flow_id]
        view = get_view()
        if view is not None and flow_id not in self._hidden:
            flow = view.get_by_id(flow_id)
            if flow is not None:
                return flow
        return self._flows.get(flow_id)

    def all(self) -> list[Flow]:
        """All flows, newest first."""
        flows = self._flows | {
            id: flow for id, flow in self._paused.items() if is_paused(flow)
        }
        view = get_view()
        if view is not None:
            in_view = {flow.id: flow for flow in view.resolve("@all")}
            self._hidden &= in_view.keys()
            flows |= {id: f for id, f in in_view.items() if id not in self._hidden}
        return sorted(
            reversed(flows.values()), key=lambda f: f.timestamp_created, reverse=True
        )

    def paused(self) -> list[Flow]:
        """Flows that wait to be resumed or dropped, oldest first."""
        return [flow for flow in reversed(self.all()) if is_paused(flow)]

    def clear(self) -> tuple[int, list[Flow]]:
        """Forget all flows that are over. Returns how many, and those that are kept.

        mitmproxy ignores what happens to flows that its view doesn't have, so nobody
        would see the rest of the others. Whether this also clears the view is up to
        mcp_view_sync_actions.
        """
        flows = self.all()
        kept = [flow for flow in flows if state(flow) in ("paused", "in_progress")]
        kept_ids = {flow.id for flow in kept}
        view = get_view()
        if view is not None and should_sync_action("clear"):
            shown = [flow for flow in kept if view.get_by_id(flow.id)]
            view.clear()
            view.add(shown)
        elif view is not None:
            self._hidden |= {flow.id for flow in flows} - kept_ids
        self._flows = {id: f for id, f in self._flows.items() if id in kept_ids}
        return len(flows) - len(kept), kept

    def count(self) -> int:
        return len(self.all())

    @property
    def max_flows(self) -> int | None:
        """How many flows are kept. None if there is a view, which keeps them all."""
        return self._max_flows if get_view() is None else None

    def set_max_flows(self, max_flows: int) -> None:
        """Change the limit, dropping the oldest flows that no longer fit."""
        self._max_flows = max_flows
        self._drop_oldest()

    def _drop_oldest(self) -> None:
        while len(self._flows) > self._max_flows:
            del self._flows[next(iter(self._flows))]


# Global storage instance - will be initialized by addon
_storage: FlowStorage | None = None


def get_storage() -> FlowStorage:
    """Get the global FlowStorage instance, creating it if there is none."""
    global _storage
    if _storage is None:
        _storage = FlowStorage()
    return _storage


def set_storage(storage: FlowStorage) -> None:
    """Set the global FlowStorage instance."""
    global _storage
    _storage = storage
