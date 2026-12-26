"""MCP tools for reading and changing mitmproxy's configuration."""

from typing import Any

from mitmproxy import ctx, exceptions, version
from mitmproxy.utils import human

from ..definitions import SETTABLE_OPTIONS
from ..privacy import REDACTED, get_redaction_engine
from ..server import ToolError
from ..storage import get_storage
from ..view_sync import program
from .common import check_filter

CURATED_OPTIONS = [
    "listen_host",
    "listen_port",
    "mode",
    "intercept",
    "intercept_active",
    "view_filter",
    "flow_detail",
    "ssl_insecure",
    "anticache",
    "anticomp",
    "showhost",
    "mcp_redact",
    "mcp_view_sync_actions",
]

_FILTERS = {"dumper_filter", "intercept", "view_filter"}
_CREDENTIALS = {"cert_passphrase", "proxyauth", "upstream_auth", "web_password"}
# These often add a token to requests, in a form that redaction doesn't recognize.
_MAY_CONTAIN_CREDENTIALS = {"map_remote", "modify_body", "modify_headers"}


def proxy_servers() -> list[dict[str, Any]]:
    """The proxy servers mitmproxy runs, with the addresses they really use."""
    proxyserver = ctx.master.addons.get("proxyserver")
    if proxyserver is None:
        return []
    return [
        {
            "mode": server.mode.full_spec,
            "listen": sorted({human.format_address(a) for a in server.listen_addrs}),
        }
        for server in proxyserver.servers
    ]


def _get_options(keys: list[str]) -> dict[str, Any]:
    hidden = set(_CREDENTIALS)
    if get_redaction_engine() is not None:
        hidden |= _MAY_CONTAIN_CREDENTIALS

    result: dict[str, Any] = {}
    for key in keys:
        if key in ctx.options:
            value = getattr(ctx.options, key)
            result[key] = REDACTED if value and key in hidden else value
    return result


def _set_option(key: str, value: Any) -> dict[str, Any]:
    option = dict(ctx.options.items()).get(key)
    if option is None:
        raise ToolError(f"Option '{key}' does not exist in {program()}")
    allowed = SETTABLE_OPTIONS | set(ctx.options.mcp_settable_options)
    if key.startswith("mcp_") or key not in allowed:
        raise ToolError(
            f"Option '{key}' is blocked and cannot be modified by tools. The user can "
            "change it in mitmproxy, or allow it with the mcp_settable_options option.",
            allowed_options=sorted(name for name in allowed if name in ctx.options),
        )
    if option.choices and value not in option.choices:
        # mitmproxy itself accepts anything here.
        raise ToolError(
            f"Failed to set option: {key} has to be one of {', '.join(option.choices)}"
        )

    note = None
    if key in _FILTERS and isinstance(value, str):
        note = check_filter(value)

    try:
        if isinstance(value, str):
            # Also understands "true" and "5", which models often send.
            ctx.options.set(f"{key}={value}")
        else:
            ctx.options.update(**{key: value})
    except (exceptions.OptionsError, TypeError) as e:
        raise ToolError(f"Failed to set option: {e}") from None
    result = {
        "status": "success",
        "key": key,
        "value": getattr(ctx.options, key),
        "message": f"Option '{key}' set successfully",
    }
    if note:
        result["note"] = note
    return result


def _get_status() -> dict[str, Any]:
    storage = get_storage()
    servers = proxy_servers()
    addresses = sorted({address for server in servers for address in server["listen"]})
    return {
        "version": version.VERSION,
        "program": program(),
        "listen_address": ", ".join(addresses) or None,
        "mode": ctx.options.mode,
        "servers": servers,
        "flow_count": storage.count(),
        "paused_flow_count": len(storage.paused()),
        "intercept_filter": ctx.options.intercept,
        "intercept_active": ctx.options.intercept_active,
        "anticache": ctx.options.anticache,
        "anticomp": ctx.options.anticomp,
        "redaction": get_redaction_engine() is not None,
    }


async def handle_config_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Run a config tool. The arguments have been checked against its schema."""
    if name == "get_options":
        keys = arguments.get("keys")
        if keys is None:
            return _get_options(CURATED_OPTIONS)
        result = _get_options(keys)
        if unknown := [key for key in keys if key not in result]:
            result["unknown_options"] = unknown
        return result

    elif name == "set_option":
        return _set_option(arguments["key"], arguments["value"])

    elif name == "get_status":
        return _get_status()

    raise ToolError(f"Unknown tool: {name}")
