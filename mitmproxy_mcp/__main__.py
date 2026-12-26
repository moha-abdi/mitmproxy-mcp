"""The `mitmproxy-mcp` command.

Everything else is imported by the command that needs it. MCP clients wait for
`connect` to start, and `install-shims` should work with broken dependencies.
"""

import argparse
import itertools
import os
import re
import shlex
import shutil
import sys
import sysconfig
from collections.abc import Sequence
from pathlib import Path

from . import __version__

# --- connect, status, addon-path ---------------------------------------------


def port_number(text: str) -> int:
    port = int(text)
    if not 0 < port <= 65535:
        raise ValueError
    return port


def _connect_command(args: argparse.Namespace) -> int:
    import anyio

    from .bridge import run

    if sys.stdin.isatty():
        print(
            "mitmproxy-mcp: this is for MCP clients, which start it themselves. "
            "Add it to the configuration of yours. Press Ctrl+C to quit.",
            file=sys.stderr,
        )
    try:
        anyio.run(run, args.port)
    except KeyboardInterrupt:
        pass
    return 0


def _status_command(args: argparse.Namespace) -> int:
    import anyio

    from .bridge import NOT_RUNNING, find_instances

    found = anyio.run(find_instances)
    if not found:
        print(NOT_RUNNING)
        return 1
    for item in found:
        instance = item.instance
        proxies = [f"{p['mode']} at {', '.join(p['listen'])}" for p in item.proxy]
        print(f"{instance.program} (pid {instance.pid}, addon {instance.version})")
        print(f"  MCP     {instance.url}")
        if item.responding:
            print(f"  Proxy   {'; '.join(proxies) or 'none'}")
        else:
            print("  Status  not responding")
        print(f"  Folder  {instance.cwd}")
    return 0


def _addon_path_command(args: argparse.Namespace) -> int:
    print(Path(__file__).resolve().parent / "script" / "addon.py")
    return 0


# --- install-shims -----------------------------------------------------------

COMMANDS = ("mitmproxy", "mitmdump", "mitmweb", "mitmproxy-mcp")

_MARKER = "Created by mitmproxy-mcp install-shims"
# What versions before 0.2.0 wrote, without a marker.
_OLD_SHIM = re.compile(
    r'#!/usr/bin/env sh\nexec "[^\n]*" "\$@"\n|@echo off\n"[^\n]*" %\*\n'
)


def _default_bin_dir() -> Path:
    if os.name == "nt":
        return Path.home() / "AppData" / "Local" / "mitmproxy-mcp" / "bin"
    return Path.home() / ".local" / "bin"


def _find_commands() -> dict[str, Path]:
    """The commands in the Python environment that this runs in."""
    scripts_dir = Path(sysconfig.get_path("scripts"))
    result = {}
    for command in COMMANDS:
        path = scripts_dir / (f"{command}.exe" if os.name == "nt" else command)
        if not path.exists():
            raise RuntimeError(
                f"Could not find '{command}' in {scripts_dir}. "
                "Install mitmproxy in this Python environment first."
            )
        result[command] = path
    return result


def _exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()  # A link can lead nowhere.


def _is_shim(path: Path) -> bool:
    """Whether an earlier install-shims made this file."""
    try:
        if path.is_symlink() or path.stat().st_size > 10_000:
            return False
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return _MARKER in text or _OLD_SHIM.fullmatch(text) is not None


def _move_aside(path: Path) -> Path:
    for number in itertools.count(1):
        backup = path.with_name(f"{path.name}.backup{number if number > 1 else ''}")
        if not _exists(backup):
            return path.rename(backup)
    raise AssertionError


def install_shims(
    bin_dir: Path, force: bool = False, is_windows: bool = os.name == "nt"
) -> tuple[list[Path], list[Path]]:
    """Make commands in `bin_dir` that run those of this environment.

    Returns the new files, and where files that were in the way are now.
    """
    plan = {}
    for command, target in _find_commands().items():
        shim = bin_dir / (f"{command}.cmd" if is_windows else command)
        # Would replace the command itself with a file that runs itself forever.
        if shim.resolve() != target.resolve():
            plan[shim] = target

    in_the_way = [shim for shim in plan if _exists(shim) and not _is_shim(shim)]
    if in_the_way and not force:
        raise FileExistsError(
            "These commands are not from mitmproxy-mcp: "
            f"{', '.join(str(path) for path in in_the_way)}. Use --force to replace "
            "them. They are kept with .backup added to their names."
        )

    bin_dir.mkdir(parents=True, exist_ok=True)
    backups = [_move_aside(shim) for shim in in_the_way]
    for shim, target in plan.items():
        if is_windows:
            path = str(target).replace("%", "%%")
            text = f'@echo off\nrem {_MARKER}\n"{path}" %*\n'
        else:
            text = f'#!/bin/sh\n# {_MARKER}\nexec {shlex.quote(str(target))} "$@"\n'
        shim.write_text(text, encoding="utf-8")
        shim.chmod(0o755)
    return list(plan), backups


def _install_shims_command(args: argparse.Namespace) -> int:
    try:
        created, backups = install_shims(args.bin_dir, force=args.force)
    except (RuntimeError, OSError) as e:
        print(f"mitmproxy-mcp: {e}", file=sys.stderr)
        return 1

    if not created:
        print(f"The commands in {args.bin_dir} already run this environment.")
    for shim in created:
        print(f"Installed {shim}")
    for backup in backups:
        print(f"Kept what was there before as {backup}")

    # What a new terminal will find. This environment is only active in this one.
    here = Path(sysconfig.get_path("scripts")).resolve()
    folders = os.environ.get("PATH", "").split(os.pathsep)
    path = os.pathsep.join(
        folder for folder in folders if Path(folder).resolve() != here
    )
    for shim in created:
        used = shutil.which(shim.stem, path=path)
        if used is None:
            print(
                f"\nNote: {args.bin_dir} is not in your PATH. Add it"
                + (
                    " in the Windows settings and restart your terminal."
                    if os.name == "nt"
                    else f' to your shell profile:\n  export PATH="{args.bin_dir}:$PATH"'
                )
            )
            break
        if Path(used).resolve() != shim.resolve():
            print(
                f"\nNote: {shim.stem} still runs {used}, which is first in your PATH."
            )
            break
    return 0


# -----------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mitmproxy-mcp",
        description="Connects MCP clients to the traffic in a running mitmproxy.",
    )
    parser.add_argument(
        "--version", action="version", version=f"mitmproxy-mcp {__version__}"
    )
    commands = parser.add_subparsers(title="commands", metavar="")

    connect = commands.add_parser(
        "connect", help="MCP server on stdio. This is what MCP clients should run"
    )
    connect.add_argument(
        "--port",
        type=port_number,
        help="Only use the mitmproxy with this mcp_port, if several are running",
    )
    connect.set_defaults(func=_connect_command)

    status = commands.add_parser("status", help="Show which mitmproxies are running")
    status.set_defaults(func=_status_command)

    addon_path = commands.add_parser(
        "addon-path", help="Print the script to load in mitmproxy"
    )
    addon_path.set_defaults(func=_addon_path_command)

    shims = commands.add_parser(
        "install-shims",
        help="Make commands outside of this Python environment that run mitmproxy in it",
    )
    shims.add_argument(
        "--bin-dir",
        type=Path,
        default=_default_bin_dir(),
        help="Where to put them (default: %(default)s)",
    )
    shims.add_argument(
        "--force",
        action="store_true",
        help="Replace commands that are not from mitmproxy-mcp. They are kept as backups",
    )
    shims.set_defaults(func=_install_shims_command)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if "func" not in args:
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
