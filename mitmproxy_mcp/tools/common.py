"""What several tool modules need."""

import re

from mitmproxy import flowfilter, http
from mitmproxy.flow import Flow

from ..server import ToolError
from ..storage import get_storage

_PATTERN = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s()~'"]+)"""
_TAKES_PATTERN = "|".join(part.code for part in flowfilter.filter_rex)

# A part of a filter with the operator behind it, as mitmproxy splits them.
_FILTER_PART = re.compile(
    rf"""[\s(!]*
    (?: ~(?:{_TAKES_PATTERN})\s+(?P<pattern>{_PATTERN})
      | ~c\s+(?P<status>[^\s()&|]+)
      | ~\w+
      | (?P<bare>{_PATTERN}) )
    [\s)]*(?P<operator>[&|]?)""",
    re.VERBOSE | re.DOTALL,
)


def find_flow(flow_id: str) -> Flow:
    flow = get_storage().get(flow_id)
    if flow is None:
        raise ToolError(
            f"Flow not found: {flow_id}. IDs have to be complete, as in get_flows. A "
            "flow is gone when it was cleared or when mitmproxy was restarted."
        )
    return flow


def check_filter(expression: str) -> str | None:
    """Refuse a filter that mitmproxy accepts, but understands in another way.

    It takes every bare word as a pattern for URLs, so nothing would ever match.
    Returns a note if there may be another mistake.
    """
    try:
        flowfilter.parse(expression)
    except ValueError:
        return None  # mitmproxy will say so.

    problem = note = None
    before: re.Match[str] | None = None  # The last part, if no operator is behind it.
    for part in _FILTER_PART.finditer(expression):
        bare, pattern = part["bare"], part["bare"] or part["pattern"] or ""
        if bare and bare.lower() in ("and", "or", "not", "&", "|"):
            problem = "The operators are & (and), | (or) and ! (not)."
        elif part["status"] and not part["status"].isdigit():
            problem = "~c takes one whole status code, such as ~c 404."
        elif before and re.search(
            r"[&|]!*$", before["bare"] or before["pattern"] or ""
        ):
            problem = "There have to be spaces around & and |."
        elif before and (bare or before["bare"]):
            problem = (
                "Put patterns with spaces or parentheses in quotes, and use & or | "
                "between expressions."
            )
        if problem is not None:
            raise ToolError(f"Invalid filter syntax: {expression} ({problem})")
        if re.search(r"[\w/]\?[\w.%-]+=", pattern):
            note = (
                "Patterns are regexes, where ? makes the character before it optional. "
                "For a question mark, write \\?."
            )
        before = None if part["operator"] else part
    return note


def find_http_flow(flow_id: str) -> http.HTTPFlow:
    flow = find_flow(flow_id)
    if not isinstance(flow, http.HTTPFlow):
        raise ToolError(f"Not an HTTP flow but {flow.type.upper()}: {flow_id}")
    return flow
