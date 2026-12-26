"""The records by which `mitmproxy-mcp connect` finds running mitmproxies."""

import json
import os
import stat
from dataclasses import replace
from pathlib import Path

import pytest

from mitmproxy_mcp import registry
from mitmproxy_mcp.registry import Instance

INSTANCE = Instance(
    id="a",
    port=9011,
    pid=1,
    program="mitmproxy",
    cwd="/projects/é",
    started_at=1.5,
    version="0.2.0",
)


def test_add_and_remove() -> None:
    assert registry.read_all() == []
    newer = replace(INSTANCE, id="b", port=9012, started_at=2.0)
    registry.add(INSTANCE)
    registry.add(newer)
    assert registry.read_all() == [newer, INSTANCE]
    registry.remove(INSTANCE)
    registry.remove(INSTANCE)
    assert registry.read_all() == [newer]


def test_records_are_private() -> None:
    registry.add(INSTANCE)
    (path,) = registry.state_dir().iterdir()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{",
        b"[]",
        b"\xff",
        b'{"id": "x"}',
        json.dumps({**INSTANCE.to_dict(), "port": "9011"}).encode(),
        json.dumps({**INSTANCE.to_dict(), "pid": True}).encode(),
    ],
)
def test_broken_records_are_skipped(content: bytes) -> None:
    registry.add(INSTANCE)
    (registry.state_dir() / "broken.json").write_bytes(content)
    (registry.state_dir() / "half.tmp").write_bytes(b"{")
    assert registry.read_all() == [INSTANCE]


def test_records_of_newer_versions() -> None:
    registry.add(INSTANCE)
    (path,) = registry.state_dir().iterdir()
    data = {**INSTANCE.to_dict(), "started_at": 2, "something_new": 1}
    path.write_text(json.dumps(data))
    assert registry.read_all() == [replace(INSTANCE, started_at=2.0)]


def test_user_without_a_home(monkeypatch: pytest.MonkeyPatch) -> None:
    def home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.delenv(registry.STATE_DIR_ENV)
    monkeypatch.setattr(Path, "home", home)
    assert registry.read_all() == []
    registry.remove(INSTANCE)
    with pytest.raises(OSError, match="home directory"):
        registry.add(INSTANCE)


@pytest.mark.skipif(os.name == "nt", reason="there is no sudo")
def test_sudo_shares_records_with_the_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """mitmproxy often needs root, the MCP client never does."""
    import pwd

    user = pwd.getpwuid(os.getuid())
    given: list[tuple[str, int, int]] = []
    monkeypatch.delenv(registry.STATE_DIR_ENV)
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("HOME", "/var/root")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda path, *ids: given.append((path, *ids)))
    assert registry.state_dir() == Path(user.pw_dir) / ".mitmproxy/mcp-instances"

    directory = tmp_path / "home" / "mcp-instances"
    monkeypatch.setattr(registry, "state_dir", lambda: directory)
    registry.add(INSTANCE)
    assert [ids for _, *ids in given] == [[user.pw_uid, user.pw_gid]] * 3
    assert [given[0][0], given[1][0]] == [directory.parent, directory]
