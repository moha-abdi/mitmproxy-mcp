"""Reading and changing options. Traffic can talk a model into trying anything."""

import asyncio
from typing import Any

import pytest
from mitmproxy import version

from .conftest import StartProxy
from .support import Origin, Proxy, free_port, never, until


async def test_status(proxy: Proxy, origin: Origin) -> None:
    await proxy.fetch(origin.url())
    await proxy.call("set_intercept_filter", filter="~q")
    client = asyncio.create_task(proxy.fetch(origin.url()))
    await proxy.paused()

    status = await proxy.call("get_status")

    address = proxy.address.removeprefix("http://")
    assert status == {
        "version": version.VERSION,
        "program": "mitmdump" if proxy.is_mitmdump else "mitmweb",
        "listen_address": address,
        "mode": ["regular"],
        "servers": [{"mode": "regular", "listen": [address]}],
        "flow_count": 2,
        "paused_flow_count": 1,
        "intercept_filter": "~q",
        "intercept_active": True,
        "anticache": False,
        "anticomp": False,
        "redaction": False,
    }
    await proxy.call("resume_all")
    await client


async def test_status_of_several_servers(proxy: Proxy) -> None:
    addresses = sorted(f"127.0.0.1:{free_port()}" for _ in range(2))
    modes = [f"regular@{addresses[0]}", f"socks5@{addresses[1]}"]
    proxy.set(mode=modes)
    servers = proxy.master.addons.get("proxyserver")
    await until(lambda: len(servers.listen_addrs()) == 2)
    status = await proxy.call("get_status")
    assert status["servers"] == [
        {"mode": mode, "listen": [address]}
        for mode, address in zip(modes, addresses, strict=True)
    ]
    assert status["listen_address"] == ", ".join(addresses)


async def test_get_options(proxy: Proxy) -> None:
    result = await proxy.call("get_options")
    assert result["mode"] == ["regular"]
    assert result["listen_host"] == "127.0.0.1"
    assert result["mcp_redact"] is False
    assert "unknown_options" not in result

    result = await proxy.call("get_options", keys=["anticache", "nonsense"])
    assert result == {"anticache": False, "unknown_options": ["nonsense"]}


async def test_passwords_are_hidden(proxy: Proxy) -> None:
    proxy.set(
        proxyauth="user:hunter2",
        upstream_auth="user:hunter2",
        modify_headers=["/~q/X-Token/hunter2"],
    )
    keys = ["proxyauth", "upstream_auth", "cert_passphrase", "modify_headers"]
    result = await proxy.call("get_options", keys=keys)
    assert result == {
        "proxyauth": "[REDACTED]",
        "upstream_auth": "[REDACTED]",
        "cert_passphrase": None,
        "modify_headers": ["/~q/X-Token/hunter2"],
    }
    proxy.set(mcp_redact=True)
    text, _ = await proxy.raw_call("get_options", keys=keys)
    assert "hunter2" not in text


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("anticache", True, True),
        ("anticache", "true", True),
        ("content_view_lines_cutoff", 5, 5),
        ("content_view_lines_cutoff", "5", 5),
        ("connection_strategy", "lazy", "lazy"),
        ("stream_large_bodies", "3m", "3m"),
        ("stream_large_bodies", None, None),
        ("intercept", "~u /a", "~u /a"),
    ],
)
async def test_set_option(proxy: Proxy, key: str, value: Any, expected: Any) -> None:
    result = await proxy.call("set_option", key=key, value=value)
    assert (result["status"], result["value"]) == ("success", expected)
    assert getattr(proxy.master.options, key) == expected


@pytest.mark.parametrize(
    ("key", "value", "problem"),
    [
        ("anticache", "perhaps", "Failed to set option"),
        ("anticache", 5, "Failed to set option"),
        ("anticache", None, "Failed to set option"),
        ("content_view_lines_cutoff", "many", "Failed to set option"),
        ("connection_strategy", "quick", "has to be one of eager, lazy"),
        ("intercept", "~nope (", "Failed to set option"),
        ("intercept", "~q and ~s", "Invalid filter syntax"),
        ("flow_detail", 3, "does not exist in"),
        ("nonsense", 1, "does not exist in"),
    ],
)
async def test_invalid_values(proxy: Proxy, key: str, value: Any, problem: str) -> None:
    before = getattr(proxy.master.options, key, None)
    result = await proxy.refused("set_option", key=key, value=value)
    assert problem in result["error"]
    assert getattr(proxy.master.options, key, None) == before


@pytest.mark.parametrize(
    ("key", "value"),
    [
        # Runs code
        ("scripts", ["/tmp/x.py"]),
        # Read or write files
        ("save_stream_file", "/tmp/x"),
        ("map_local", ["|a|/etc"]),
        ("modify_body", ["/~q/a/@/etc/passwd"]),
        ("rfile", "/tmp/x"),
        ("client_certs", "/tmp"),
        ("confdir", "/tmp"),
        # Redirect traffic, or expose the proxy
        ("map_remote", ["|a|b"]),
        ("mode", ["regular@0.0.0.0:1"]),
        ("listen_host", "0.0.0.0"),
        ("block_global", False),
        ("proxyauth", "a:b"),
        # Weaken protections
        ("ssl_insecure", True),
        ("mcp_redact", False),
        ("mcp_redact_patterns", "[]"),
        ("mcp_settable_options", ["scripts"]),
        ("mcp_max_flows", 1),
        ("mcp_port", 1),
    ],
)
async def test_blocked_options(proxy: Proxy, key: str, value: Any) -> None:
    before = getattr(proxy.master.options, key, None)
    result = await proxy.refused("set_option", key=key, value=value)
    assert "is blocked" in result["error"]
    assert "anticache" in result["allowed_options"]
    assert getattr(proxy.master.options, key, None) == before


async def test_user_can_allow_more_options(start_proxy: StartProxy) -> None:
    allowed = ["map_remote", "mcp_redact"]
    async with start_proxy(mcp_settable_options=allowed, mcp_redact=True) as proxy:
        await proxy.call("set_option", key="map_remote", value=["|http://a|http://b"])
        assert proxy.master.options.map_remote == ["|http://a|http://b"]
        await proxy.call("set_option", key="map_remote", value="|http://c|http://d")
        assert proxy.master.options.map_remote == ["|http://c|http://d"]
        # Its own options stay with the user.
        await proxy.refused("set_option", key="mcp_redact", value=False)
        assert proxy.master.options.mcp_redact is True


async def test_other_options_keep_working(proxy: Proxy, origin: Origin) -> None:
    """Changing an option at runtime must not disturb what is going on."""
    origin.answers["/never"] = never
    client = asyncio.create_task(proxy.fetch(origin.url("/never")))
    await until(lambda: origin.received)
    await proxy.fetch(origin.url("/a"))
    await proxy.call("set_option", key="anticache", value=True)
    assert len(await proxy.flows()) == 2
    await proxy.fetch(origin.url("/b"), headers={"If-None-Match": "x"})
    assert origin.last.header("If-None-Match") == []
    client.cancel()
