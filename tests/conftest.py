from __future__ import annotations

import sys

if sys.platform == "win32":
    sys.modules.setdefault("_wmi", None)

import pytest
from make_samples import build
from mcp.client import Client

from wireshark_mcp import config, runner
from wireshark_mcp.server import create_server


@pytest.fixture(scope="session")
def samples(tmp_path_factory) -> dict[str, str]:
    """Paths of the sample captures: web, suspicious, misc, cut."""
    return {k: str(v) for k, v in build(tmp_path_factory.mktemp("samples")).items()}


@pytest.fixture(autouse=True)
def work_dir(tmp_path, monkeypatch):
    """Every test gets its own work folder and fresh settings."""
    folder = tmp_path / "work"
    monkeypatch.setenv("WIRESHARK_MCP_WORK_DIR", str(folder))
    config.settings.cache_clear()
    runner.clear_cache()
    yield folder.resolve()
    config.settings.cache_clear()


class ToolFailed(Exception):
    pass


@pytest.fixture
def call():
    """await call("tool_name", arg=...) through a real MCP client; returns the structured result."""

    async def _call(name: str, **arguments):
        async with Client(create_server()) as client:
            result = await client.call_tool(name, arguments)
        if result.is_error:
            raise ToolFailed("\n".join(getattr(c, "text", "") for c in result.content))
        data = result.structured_content
        if isinstance(data, dict) and set(data) == {"result"}:
            return data["result"]
        return data

    return _call
