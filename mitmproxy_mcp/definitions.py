"""The tools as clients see them: names, descriptions and arguments.

The code behind them is in tools/. It is separate because these are all that
`mitmproxy-mcp connect` needs. Nothing here may import mitmproxy, as that takes
long, and every client waits for its server to start.
"""

from typing import Any

import mcp.types as types

# How much of a body to return unless the tool call asks for more.
BODY_LIMIT = 10 * 1024

# Clients use these to decide which calls need the user's approval.
READ_ONLY = types.ToolAnnotations(read_only_hint=True, open_world_hint=False)
CHANGES_STATE = types.ToolAnnotations(
    read_only_hint=False, destructive_hint=False, open_world_hint=False
)
DESTRUCTIVE = types.ToolAnnotations(
    read_only_hint=False, destructive_hint=True, open_world_hint=False
)
SENDS_REQUEST = types.ToolAnnotations(
    read_only_hint=False, destructive_hint=True, open_world_hint=True
)

BODY_ENCODING: dict[str, Any] = {
    "type": "string",
    "enum": ["text", "base64"],
    "description": "How body is written: text (default), or base64 for binary data",
    "default": "text",
}
# As tools show them, too.
_HEADER_VALUES: dict[str, Any] = {
    "type": ["string", "array"],
    "items": {"type": "string"},
}


# --- Flow tools --------------------------------------------------------------

_FLOW_ID = {"type": "string", "description": "Unique flow identifier"}
_OFFSET = {
    "type": "integer",
    "description": "Number of flows to skip (default 0)",
    "default": 0,
    "minimum": 0,
}
_LIMIT = {
    "type": "integer",
    "description": "Maximum flows to return (default 50, max 500)",
    "default": 50,
    "minimum": 1,
    "maximum": 500,
}
_BODY_PART = {
    "flow_id": _FLOW_ID,
    "body_offset": {
        "type": "integer",
        "description": "Where in the body to start (default 0)",
        "default": 0,
        "minimum": 0,
    },
    "body_limit": {
        "type": "integer",
        "description": f"How much of the body to return (default {BODY_LIMIT})",
        "default": BODY_LIMIT,
        "minimum": 0,
        "maximum": 100_000,
    },
    "body_encoding": {
        "type": "string",
        "enum": ["text", "base64"],
        "description": "text (default), or base64 for the exact bytes of binary data. Offset and limit then count bytes instead of characters.",
        "default": "text",
    },
}

FLOW_TOOLS: list[types.Tool] = [
    types.Tool(
        name="get_flows",
        description="List captured flows, newest first, with pagination and filtering. response_size is the size as sent, often compressed.",
        input_schema={
            "type": "object",
            "properties": {
                "offset": _OFFSET,
                "limit": _LIMIT,
                "method": {
                    "type": "string",
                    "description": "Filter by HTTP method (GET, POST, etc.)",
                },
                "url_pattern": {
                    "type": "string",
                    "description": "Filter by URL regex pattern, ignoring case",
                },
                "status_code": {
                    "type": "integer",
                    "description": "Filter by response status code",
                },
                "marked": {
                    "type": "boolean",
                    "description": "Only flows that are marked, by the user or with mark_flow",
                },
                "type": {
                    "type": "string",
                    "enum": ["http", "dns", "tcp", "udp", "all"],
                    "description": "Which kind of traffic to list (default http, which includes WebSockets)",
                    "default": "http",
                },
            },
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="get_flow_by_id",
        description="Get complete details of a single flow by its ID. Long bodies are cut. Read the rest with get_flow_request or get_flow_response.",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": _FLOW_ID,
                "body_limit": {
                    "type": "integer",
                    "description": f"How many characters of each body to return (default {BODY_LIMIT}). Use 0 for headers only.",
                    "default": BODY_LIMIT,
                    "minimum": 0,
                    "maximum": 100_000,
                },
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="search_flows",
        description="Search flows by regex pattern across URL, method, status, and headers, and optionally in bodies. Each result says where the pattern matched first. For a match in a body, get_flow_request or get_flow_response can read on from there, with the body_offset (and body_encoding, if there is one) of the match. For one in a message, use its message_index as the offset for get_flow_messages.",
        input_schema={
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regex pattern to search for, ignoring case. Headers are searched as 'name: value'.",
                    "minLength": 1,
                },
                "include_bodies": {
                    "type": "boolean",
                    "description": "Also search request and response bodies up to 5 MB, and WebSocket, TCP and UDP messages (default false)",
                    "default": False,
                },
                "offset": _OFFSET,
                "limit": _LIMIT,
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="get_flow_request",
        description="Get only the request portion of a flow, or a part of a long request body",
        input_schema={
            "type": "object",
            "properties": _BODY_PART,
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="get_flow_response",
        description="Get only the response portion of a flow, or a part of a long response body",
        input_schema={
            "type": "object",
            "properties": _BODY_PART,
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="get_flow_messages",
        description="Read the messages of a WebSocket, TCP or UDP flow, oldest first",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": _FLOW_ID,
                "offset": {
                    "type": "integer",
                    "description": "Number of messages to skip (default 0). Negative values count from the end, so -10 starts at the tenth-last message.",
                    "default": 0,
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum messages to return (default 50, max 500)",
                    "default": 50,
                    "minimum": 1,
                    "maximum": 500,
                },
                "message_limit": {
                    "type": "integer",
                    "description": "How many characters of each message to return (default 500)",
                    "default": 500,
                    "minimum": 1,
                    "maximum": 100_000,
                },
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="mark_flow",
        description="Mark a flow in mitmproxy (equivalent to marking from UI)",
        input_schema={
            "type": "object",
            "properties": {"flow_id": _FLOW_ID},
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
    types.Tool(
        name="unmark_flow",
        description="Remove mark from a flow in mitmproxy",
        input_schema={
            "type": "object",
            "properties": {"flow_id": _FLOW_ID},
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
    types.Tool(
        name="focus_flow",
        description="Move mitmproxy view focus to a specific visible flow by ID. Only in the mitmproxy console.",
        input_schema={
            "type": "object",
            "properties": {"flow_id": _FLOW_ID},
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
    types.Tool(
        name="focus_flow_index",
        description="Move mitmproxy view focus by visible list index (supports negative indices, e.g. -1 for last). Only in the mitmproxy console.",
        input_schema={
            "type": "object",
            "properties": {
                "index": {
                    "type": "integer",
                    "description": "Zero-based index in current visible view. Negative values count from end.",
                },
            },
            "required": ["index"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
    types.Tool(
        name="clear_flows",
        description="Clear all flows that are over, and clear mitmproxy's flow view when enabled by mcp_view_sync_actions (action: clear). Paused flows and those in progress stay.",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        annotations=DESTRUCTIVE,
    ),
    types.Tool(
        name="get_flow_count",
        description="Get total number of captured flows",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="export_flows",
        description="Export HTTP flows to HAR (HTTP Archive) format, with complete bodies. Returns small exports directly. Larger ones are saved to a temporary file and its path is returned.",
        input_schema={
            "type": "object",
            "properties": {
                "flow_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Optional list of flow IDs to export. Exports all if not provided.",
                },
                "to_file": {
                    "type": "boolean",
                    "description": "Save to a file even if the export is small (default false)",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
]


# --- Replay tools ------------------------------------------------------------

DEFAULT_TIMEOUT = 30
# The stdio bridge gives up on a call after 120 seconds.
_MAX_TIMEOUT = 100
RESPONSE_LIMIT = 2000

_SENDING = {
    "timeout": {
        "type": "number",
        "description": f"Seconds to wait for the complete response (default {DEFAULT_TIMEOUT}, max {_MAX_TIMEOUT})",
        "default": DEFAULT_TIMEOUT,
        "exclusiveMinimum": 0,
        "maximum": _MAX_TIMEOUT,
    },
    "body_limit": {
        "type": "integer",
        "description": f"How many characters of the response body to return (default {RESPONSE_LIMIT}). get_flow_response reads the rest.",
        "default": RESPONSE_LIMIT,
        "minimum": 0,
        "maximum": 100_000,
    },
}

REPLAY_TOOLS: list[types.Tool] = [
    types.Tool(
        name="replay_request",
        description="Replay a captured request as-is and return the new response. When mcp_view_sync_actions includes replay (the default), the original flow is replayed in place, so its captured response is replaced; otherwise a new flow is created. To keep the original, use modify_and_send without changes.",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": {
                    "type": "string",
                    "description": "ID of the flow to replay",
                },
                **_SENDING,
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=SENDS_REQUEST,
    ),
    types.Tool(
        name="send_request",
        description="Send an arbitrary HTTP request through mitmproxy and return the response. Creates a new flow, and adds it to mitmproxy's view based on mcp_view_sync_actions (action: replay). Redirects are not followed.",
        input_schema={
            "type": "object",
            "properties": {
                "method": {
                    "type": "string",
                    "description": "HTTP method (GET, POST, PUT, DELETE, etc.)",
                    "default": "GET",
                },
                "url": {
                    "type": "string",
                    "description": "Full URL to send the request to. The path is sent exactly as written.",
                },
                "headers": {
                    "type": "object",
                    "description": "Optional headers as key-value pairs. A list of values repeats a header. Host, User-Agent and Accept have defaults. Content-Length is always set to fit the body.",
                    "additionalProperties": _HEADER_VALUES,
                },
                "body": {
                    "type": "string",
                    "description": "Optional request body",
                },
                "body_encoding": BODY_ENCODING,
                **_SENDING,
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        annotations=SENDS_REQUEST,
    ),
    types.Tool(
        name="modify_and_send",
        description="Send a copy of a captured request with changes and return the response. Allows changing method, URL, headers, or body. Everything else, such as cookies and tokens, is sent as captured. Creates a new flow, and adds it to mitmproxy's view based on mcp_view_sync_actions (action: replay).",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": {
                    "type": "string",
                    "description": "ID of the flow to modify and send",
                },
                "method": {
                    "type": "string",
                    "description": "New HTTP method (optional, keeps original if not specified)",
                },
                "url": {
                    "type": "string",
                    "description": "New URL (optional, keeps original if not specified). The path is sent exactly as written.",
                },
                "headers": {
                    "type": "object",
                    "description": "Headers to add or replace (optional). A list of values repeats a header. Content-Length is always set to fit the body.",
                    "additionalProperties": _HEADER_VALUES,
                },
                "remove_headers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Header names to remove (optional)",
                },
                "body": {
                    "type": "string",
                    "description": "New request body (optional, keeps original if not specified). It is compressed if Content-Encoding says so.",
                },
                "body_encoding": BODY_ENCODING,
                **_SENDING,
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=SENDS_REQUEST,
    ),
    types.Tool(
        name="duplicate_flow",
        description="Clone a flow without sending it. Creates a copy with a new ID, and adds it to mitmproxy's view based on mcp_view_sync_actions (action: replay). Useful to keep a response before replay_request replaces it.",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": {
                    "type": "string",
                    "description": "ID of the flow to duplicate",
                },
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
]


# --- Intercept tools ---------------------------------------------------------

INTERCEPT_TOOLS: list[types.Tool] = [
    types.Tool(
        name="set_intercept_filter",
        description="Set mitmproxy intercept filter to pause matching traffic, so that it can be inspected, changed with resume_flow, or dropped. A filter pauses requests and also their responses; start it with '~q &' for requests only or '~s &' for responses only. A WebSocket, TCP or UDP connection that matches is paused at each of its messages. Paused clients wait, so clear the filter when done. Empty string disables interception.",
        input_schema={
            "type": "object",
            "properties": {
                "filter": {
                    "type": "string",
                    "description": "A filter in mitmproxy's syntax. Examples: '~q & ~u httpbin' (requests with httpbin in the URL), '~s & ~c 500' (responses with this status code), '~q & ~m POST & !(~d a.com | ~d b.com)' (POST requests, except to these domains), '~q & ~h \"X-Tenant: acme\"' (requests with this header). Patterns are regexes, so write \\? for a question mark. Empty string disables interception.",
                },
            },
            "required": ["filter"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
    types.Tool(
        name="get_intercepted_flows",
        description="List all currently intercepted flows that are awaiting resume or drop decision, and whether each is paused at its request or its response",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="resume_flow",
        description="Resume a single intercepted flow to continue processing, optionally with changes. A flow paused at its request can get a new method, URL, headers and body. One paused at its response can get a new status_code, headers and body. A paused WebSocket, TCP or UDP message can get a new body.",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": {
                    "type": "string",
                    "description": "ID of the intercepted flow to resume",
                },
                "method": {
                    "type": "string",
                    "description": "New HTTP method (optional, requests only)",
                },
                "url": {
                    "type": "string",
                    "description": "New URL (optional, requests only)",
                },
                "status_code": {
                    "type": "integer",
                    "description": "New status code (optional, responses only)",
                    "minimum": 200,
                    "maximum": 999,
                },
                "headers": {
                    "type": "object",
                    "description": "Headers to add or replace (optional). A list of values repeats a header, such as Set-Cookie.",
                    "additionalProperties": _HEADER_VALUES,
                },
                "remove_headers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Header names to remove (optional)",
                },
                "body": {
                    "type": "string",
                    "description": "New body (optional). It is compressed if Content-Encoding says so.",
                },
                "body_encoding": BODY_ENCODING,
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=SENDS_REQUEST,
    ),
    types.Tool(
        name="resume_all",
        description="Resume all currently intercepted flows",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        annotations=SENDS_REQUEST,
    ),
    types.Tool(
        name="drop_flow",
        description="Drop/kill an intercepted flow without forwarding it. The client's connection is closed. For a WebSocket, TCP or UDP flow, only the paused message is dropped.",
        input_schema={
            "type": "object",
            "properties": {
                "flow_id": {
                    "type": "string",
                    "description": "ID of the intercepted flow to drop",
                },
            },
            "required": ["flow_id"],
            "additionalProperties": False,
        },
        annotations=DESTRUCTIVE,
    ),
]


# --- Config tools ------------------------------------------------------------

# What tools may change. The model reads traffic that anyone can write to, so this
# leaves out everything that runs code, reads or writes files, redirects traffic, or
# weakens a protection. Users can add to it with the mcp_settable_options option.
SETTABLE_OPTIONS = {
    "anticache",
    "anticomp",
    "connection_strategy",
    "console_focus_follow",
    "content_view_lines_cutoff",
    "dumper_filter",
    "flow_detail",
    "http2",
    "http3",
    "intercept",
    "intercept_active",
    "showhost",
    "store_streamed_bodies",
    "stream_large_bodies",
    "view_filter",
    "view_order",
    "view_order_reversed",
}

CONFIG_TOOLS: list[types.Tool] = [
    types.Tool(
        name="get_options",
        description="Get current mitmproxy option values. Returns curated set of commonly useful options by default, or specific options if keys are provided. Passwords are hidden.",
        input_schema={
            "type": "object",
            "properties": {
                "keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of specific option keys to retrieve. If not provided, returns curated set of common options.",
                },
            },
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
    types.Tool(
        name="set_option",
        description=f"Set a mitmproxy option value. Allowed options: {', '.join(sorted(SETTABLE_OPTIONS))}, and what the user adds with mcp_settable_options. Some exist only in mitmproxy and mitmweb, or only in mitmdump.",
        input_schema={
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "description": "Option key to set",
                },
                "value": {
                    "description": "Option value (type depends on the option)",
                },
            },
            "required": ["key", "value"],
            "additionalProperties": False,
        },
        annotations=CHANGES_STATE,
    ),
    types.Tool(
        name="get_status",
        description="Get proxy status information including version, listen address, mode, flow count, and interception settings.",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    ),
]


ALL_TOOLS: list[types.Tool] = [
    *FLOW_TOOLS,
    *REPLAY_TOOLS,
    *INTERCEPT_TOOLS,
    *CONFIG_TOOLS,
]
