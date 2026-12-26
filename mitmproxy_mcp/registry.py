"""Records of running mitmproxy instances, so MCP clients can find them.

Every mitmproxy that serves MCP over HTTP writes one small JSON file while it
runs. `mitmproxy-mcp connect` reads them to learn which ports are in use, so
nothing has to be configured when a port changes or several proxies are open.

A record is only a hint. The process may have crashed without removing it, so
readers confirm an instance through its /health endpoint before using it.
"""

import json
import logging
import os
import tempfile
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

STATE_DIR_ENV = "MITMPROXY_MCP_STATE_DIR"


@dataclass(frozen=True)
class Instance:
    """One running mitmproxy that serves MCP."""

    id: str
    """Random per start. Tells apart two processes that used the same port."""
    port: int
    """The MCP port, not the proxy port."""
    pid: int
    program: str
    """mitmproxy, mitmweb or mitmdump."""
    cwd: str
    started_at: float
    version: str
    """The mitmproxy-mcp version it runs."""

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "Instance":
        """Build an instance from parsed JSON. Raises ValueError if it isn't one."""
        if not isinstance(data, dict):
            raise ValueError("not an instance record")
        values: dict[str, Any] = {}
        for field in fields(cls):
            value = data.get(field.name)
            if field.type is float and type(value) is int:
                value = float(value)
            if type(value) is not field.type:
                raise ValueError(f"bad or missing field: {field.name}")
            values[field.name] = value
        return cls(**values)


def _sudo_user() -> tuple[int, int, Path] | None:
    """The user who ran sudo, as (uid, gid, home). None when not under sudo.

    Transparent and local modes often need root, while the MCP client runs as
    the normal user. Both have to agree on where the records are.
    """
    if os.name != "posix" or os.geteuid() != 0:
        return None
    try:
        import pwd

        entry = pwd.getpwuid(int(os.environ["SUDO_UID"]))
    except (KeyError, ValueError):
        return None
    return entry.pw_uid, entry.pw_gid, Path(entry.pw_dir)


def give_to_sudo_user(path: Path) -> None:
    """Hand a file created under sudo to the user who ran sudo."""
    user = _sudo_user()
    if user is not None:
        os.chown(path, user[0], user[1])


def state_dir() -> Path:
    """Where the records are. Raises OSError if there is no place for them."""
    override = os.environ.get(STATE_DIR_ENV)
    if override:
        return Path(override)
    user = _sudo_user()
    try:
        home = user[2] if user is not None else Path.home()
    except RuntimeError as e:  # Such as in a container, with a user it doesn't know.
        raise OSError(str(e)) from None
    return home / ".mitmproxy" / "mcp-instances"


def _record_path(instance: Instance) -> Path:
    return state_dir() / f"{instance.id}.json"


def add(instance: Instance) -> None:
    """Write the record for a running instance."""
    directory = state_dir()
    for parent in (directory.parent, directory):
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
            give_to_sudo_user(parent)

    # Write to a temporary file first, so a reader never sees half a record.
    fd, name = tempfile.mkstemp(dir=directory, suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(instance.to_dict(), file)
        give_to_sudo_user(temporary)
        temporary.replace(_record_path(instance))
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def remove(instance: Instance) -> None:
    """Delete the record of an instance that stopped."""
    try:
        _record_path(instance).unlink(missing_ok=True)
    except OSError as e:
        logger.debug("could not remove instance record: %s", e)


def read_all() -> list[Instance]:
    """All records, newest first. Unreadable files are skipped."""
    instances = []
    try:
        paths = sorted(state_dir().glob("*.json"))
    except OSError:
        return []
    for path in paths:
        try:
            instances.append(
                Instance.from_dict(json.loads(path.read_text(encoding="utf-8")))
            )
        except (OSError, ValueError) as e:
            logger.debug("skipping instance record %s: %s", path, e)
    return sorted(instances, key=lambda i: i.started_at, reverse=True)
