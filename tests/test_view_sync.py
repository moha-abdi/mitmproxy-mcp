"""The mcp_view_sync_actions option."""

import pytest

from mitmproxy_mcp.view_sync import parse_view_sync_actions


def test_parse_all_actions():
    assert parse_view_sync_actions("all") == {"replay", "clear"}


def test_parse_none_actions():
    assert parse_view_sync_actions("none") == set()


def test_parse_subset_actions():
    assert parse_view_sync_actions("replay") == {"replay"}
    assert parse_view_sync_actions("clear,replay") == {"replay", "clear"}


@pytest.mark.parametrize(
    "raw_value",
    [
        "",
        "unknown",
        "replay,unknown",
        "all,replay",
        "none,clear",
        "replay,,clear",
    ],
)
def test_parse_invalid_values(raw_value: str):
    with pytest.raises(ValueError):
        parse_view_sync_actions(raw_value)
