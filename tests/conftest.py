"""Fixtures that several test files use. support.py has what they are made of."""

import contextlib
import logging
import tempfile
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from mitmproxy_mcp import bridge
from mitmproxy_mcp.privacy import reset_redaction_engine
from mitmproxy_mcp.registry import STATE_DIR_ENV

from .support import (
    Mitmdump,
    Origin,
    Proxy,
    SecureOrigin,
    create_certificate,
    running_proxy,
)

StartProxy = Callable[..., contextlib.AbstractAsyncContextManager[Proxy]]


@pytest.fixture(scope="session")
def confdir(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Where mitmproxy keeps its certificates. Creating them takes a while."""
    return str(tmp_path_factory.mktemp("confdir"))


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep tests away from what the user runs, and temporary files together."""
    monkeypatch.setenv(STATE_DIR_ENV, str(tmp_path / "instances"))
    monkeypatch.setattr(bridge, "DEFAULT_PORT", 1)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    yield
    reset_redaction_engine()


@pytest.fixture(autouse=True)
def no_errors(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """mitmproxy shows errors to the user, and exits if there is one at startup."""
    yield
    errors = [r for r in caplog.get_records("call") if r.levelno >= logging.ERROR]
    assert not errors, "\n".join(record.getMessage() for record in errors)


@pytest.fixture
async def origin() -> AsyncIterator[Origin]:
    async with Origin().running() as server:
        yield server


@pytest.fixture
async def secure_origin(tmp_path: Path) -> AsyncIterator[SecureOrigin]:
    certificate = create_certificate(tmp_path / "origin.pem")
    async with SecureOrigin(certificate).running() as server:
        yield server


@pytest.fixture(params=["mitmdump", "mitmweb"])
def start_proxy(request: pytest.FixtureRequest, confdir: str) -> StartProxy:
    """Starts a proxy with other options than `proxy` has."""

    def start(**settings: Any) -> contextlib.AbstractAsyncContextManager[Proxy]:
        return running_proxy(request.param, confdir, **settings)

    return start


@pytest.fixture
def mitmdump(confdir: str, tmp_path: Path) -> Iterator[Mitmdump]:
    program = Mitmdump(confdir, tmp_path / "mitmdump.log")
    yield program
    program.kill()


@pytest.fixture
async def proxy(start_proxy: StartProxy) -> AsyncIterator[Proxy]:
    async with start_proxy() as running:
        yield running
