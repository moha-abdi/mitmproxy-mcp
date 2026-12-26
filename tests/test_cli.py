"""The mitmproxy-mcp command."""

import asyncio
import os
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

from mitmproxy_mcp import __main__ as cli
from mitmproxy_mcp import __version__

from .support import Proxy

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs a POSIX shell")


def test_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    output = capsys.readouterr().out
    for command in ("connect", "status", "addon-path", "install-shims"):
        assert command in output


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert capsys.readouterr().out == f"mitmproxy-mcp {__version__}\n"


def test_addon_path(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["addon-path"]) == 0
    path = Path(capsys.readouterr().out.rstrip("\n"))
    assert path.is_file()
    # mitmproxy makes everything in this folder importable for all scripts.
    assert [p.name for p in path.parent.glob("*.py")] == ["addon.py"]


def test_status_without_mitmproxy(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["status"]) == 1
    assert "mitmproxy is not running" in capsys.readouterr().out


async def test_status(proxy: Proxy, capsys: pytest.CaptureFixture[str]) -> None:
    # The proxy runs in this thread.
    assert await asyncio.to_thread(cli.main, ["status"]) == 0
    output = capsys.readouterr().out
    assert proxy.address.removeprefix("http://") in output
    assert ("mitmdump" if proxy.is_mitmdump else "mitmweb") in output
    assert f"(pid {os.getpid()}, addon {__version__})" in output
    assert os.getcwd() in output


@pytest.mark.parametrize("port", ["0", "65536", "web"])
def test_ports_that_do_not_exist(port: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["connect", "--port", port])
    assert repr(port) in capsys.readouterr().err


def test_connect_ends_with_its_client() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "mitmproxy_mcp", "connect"],
        input=b"",
        capture_output=True,
        timeout=30,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")


# --- install-shims -----------------------------------------------------------


@pytest.fixture
def commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Commands of a Python environment. Its path is as awkward as can be."""
    scripts = tmp_path / "my \"env\" 'x' $HOME" / "bin"
    scripts.mkdir(parents=True)
    result = {}
    for name in cli.COMMANDS:
        result[name] = scripts / name
        result[name].write_text(f'#!/bin/sh\necho {name} "$@"\n')
        result[name].chmod(0o755)
    monkeypatch.setattr(cli, "_find_commands", lambda: result)
    return result


@pytest.fixture
def bin_dir(tmp_path: Path, commands: dict[str, Path]) -> Path:
    return tmp_path / "bin"


@posix_only
def test_shims_run_the_commands(bin_dir: Path) -> None:
    created, backups = cli.install_shims(bin_dir)
    assert [path.name for path in created] == list(cli.COMMANDS)
    assert backups == []
    for path in created:
        output = subprocess.check_output([path, "-s", "a b", "$x"], text=True)
        assert output == f"{path.name} -s a b $x\n"


def test_shims_for_windows(bin_dir: Path, commands: dict[str, Path]) -> None:
    created, _ = cli.install_shims(bin_dir, is_windows=True)
    assert [path.name for path in created] == [f"{name}.cmd" for name in cli.COMMANDS]
    for path, target in zip(created, commands.values(), strict=True):
        assert path.read_text().splitlines()[-1] == f'"{target}" %*'


@pytest.mark.parametrize(
    "old",
    ['#!/usr/bin/env sh\nexec "/old/env/bin/mitmproxy" "$@"\n', None],
    ids=["version 0.1", "current version"],
)
@posix_only
def test_own_shims_are_replaced(
    bin_dir: Path, commands: dict[str, Path], old: str | None
) -> None:
    cli.install_shims(bin_dir)
    if old is not None:
        (bin_dir / "mitmproxy").write_text(old)
    _, backups = cli.install_shims(bin_dir)
    assert backups == []
    output = subprocess.check_output([bin_dir / "mitmproxy"], text=True)
    assert output == "mitmproxy\n"


@posix_only
def test_other_commands_are_not_lost(
    bin_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bin_dir.mkdir()
    (bin_dir / "mitmweb").write_text("mine")
    (bin_dir / "mitmdump").symlink_to(tmp_path / "gone")

    assert cli.main(["install-shims", "--bin-dir", str(bin_dir)]) == 1
    error = capsys.readouterr().err
    assert str(bin_dir / "mitmweb") in error
    assert str(bin_dir / "mitmdump") in error
    # Nothing is done by halves.
    assert sorted(p.name for p in bin_dir.iterdir()) == ["mitmdump", "mitmweb"]

    assert cli.main(["install-shims", "--force", "--bin-dir", str(bin_dir)]) == 0
    assert str(bin_dir / "mitmweb.backup") in capsys.readouterr().out
    assert (bin_dir / "mitmweb.backup").read_text() == "mine"
    assert (bin_dir / "mitmdump.backup").is_symlink()
    assert subprocess.check_output([bin_dir / "mitmweb"], text=True) == "mitmweb\n"

    (bin_dir / "mitmweb").write_text("mine again")
    cli.install_shims(bin_dir, force=True)
    assert (bin_dir / "mitmweb.backup").read_text() == "mine"
    assert (bin_dir / "mitmweb.backup2").read_text() == "mine again"


@posix_only
def test_a_command_is_not_replaced_with_itself(
    commands: dict[str, Path], bin_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scripts = commands["mitmproxy"].parent
    before = commands["mitmproxy"].read_text()
    arguments = ["install-shims", "--force", "--bin-dir"]
    assert cli.main([*arguments, str(scripts)]) == 0
    assert "already run this environment" in capsys.readouterr().out
    assert commands["mitmproxy"].read_text() == before

    # uv and pipx link to the commands in their environments.
    bin_dir.mkdir()
    (bin_dir / "mitmproxy").symlink_to(commands["mitmproxy"])
    assert cli.main([*arguments, str(bin_dir)]) == 0
    assert (bin_dir / "mitmproxy").is_symlink()
    assert (bin_dir / "mitmweb").is_file()
    assert commands["mitmproxy"].read_text() == before


@posix_only
def test_notes_about_the_path(
    bin_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    arguments = ["install-shims", "--bin-dir", str(bin_dir)]
    # With this environment activated, but it won't be in the next terminal.
    active = sysconfig.get_path("scripts")
    for path in ("/nowhere", f"{active}:/nowhere"):
        monkeypatch.setenv("PATH", path)
        assert cli.main(arguments) == 0
        assert "is not in your PATH" in capsys.readouterr().out

    for path in (str(bin_dir), f"{active}:{bin_dir}"):
        monkeypatch.setenv("PATH", path)
        assert cli.main(arguments) == 0
        assert "Note" not in capsys.readouterr().out

    first = tmp_path / "homebrew" / "mitmproxy"
    first.parent.mkdir()
    first.write_text("")
    first.chmod(0o755)
    monkeypatch.setenv("PATH", f"{first.parent}:{bin_dir}")
    assert cli.main(arguments) == 0
    assert f"mitmproxy still runs {first}" in capsys.readouterr().out


def test_commands_of_this_environment() -> None:
    found = cli._find_commands()
    assert list(found) == list(cli.COMMANDS)
    assert all(path.is_file() for path in found.values())


def test_mitmproxy_is_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli.sysconfig, "get_path", lambda name: str(tmp_path))
    assert cli.main(["install-shims", "--bin-dir", str(tmp_path / "bin")]) == 1
    assert "Could not find 'mitmproxy'" in capsys.readouterr().err
    assert not (tmp_path / "bin").exists()
