"""Runs the server the way a real client does: as a separate process."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

SRC = str(Path(__file__).parent.parent / "src")


def server_env(work_dir) -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": SRC, "WIRESHARK_MCP_WORK_DIR": str(work_dir)}


def stdio(work_dir):
    return stdio_client(
        StdioServerParameters(
            command=sys.executable, args=["-m", "wireshark_mcp"], env=server_env(work_dir)
        )
    )


async def test_stdio_session(samples, work_dir):
    started = time.perf_counter()
    async with Client(stdio(work_dir)) as client:
        tools = (await client.list_tools()).tools
        assert time.perf_counter() - started < 10
        assert len(tools) >= 40
        result = await client.call_tool("capture_info", {"file": samples["web"]})
        assert not result.is_error
        results = await asyncio.gather(
            *(client.call_tool("protocol_hierarchy", {"file": samples[n]}) for n in ("web", "misc", "suspicious"))
        )
        assert not any(r.is_error for r in results)
        # A failure must explain itself and leave the server usable.
        bad = await client.call_tool("list_packets", {"file": samples["web"], "display_filter": "nosuch == 1"})
        assert bad.is_error and "nosuch" in bad.content[0].text
        missing = await client.call_tool("capture_info", {"file": "no-such-file.pcap"})
        assert missing.is_error and "not found" in missing.content[0].text.lower()
        assert not (await client.call_tool("wireshark_status", {})).is_error


async def test_http_session(samples, work_dir):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [sys.executable, "-m", "wireshark_mcp", "--transport", "http", "--port", str(port)],
        env=server_env(work_dir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                assert proc.poll() is None, "server stopped"
                await asyncio.sleep(0.1)
        async with Client(f"http://127.0.0.1:{port}/mcp") as client:
            result = await client.call_tool("capture_info", {"file": samples["web"]})
            assert not result.is_error
        # A web page must not reach the server, neither directly nor through DNS tricks.
        for headers in ({"Host": "evil.example"}, {"Origin": "http://evil.example"}):
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp", b"{}", {"Content-Type": "application/json", **headers}
            )
            with pytest.raises(urllib.error.HTTPError) as refused:
                await asyncio.to_thread(urllib.request.urlopen, request, timeout=5)
            assert refused.value.code in (403, 421)
            refused.value.close()
    finally:
        proc.kill()
        proc.wait()


async def test_every_file_tool_answers_on_every_sample(samples):
    """All tools that need only a file: no crash, no internal separators in the answer."""
    from wireshark_mcp.server import create_server

    async with Client(create_server()) as client:
        tools = [
            t.name for t in (await client.list_tools()).tools
            if t.input_schema.get("required") == ["file"] and t.annotations.read_only_hint
        ]
        assert len(tools) >= 15
        jobs = [(t, s) for t in tools for s in samples]
        results = await asyncio.gather(*(client.call_tool(t, {"file": samples[s]}) for t, s in jobs))
    for (tool, sample), result in zip(jobs, results):
        text = "".join(getattr(c, "text", "") for c in result.content)
        assert not result.is_error, f"{tool} on {sample}: {text[:500]}"
        assert "\\u001f" not in text and "\x1f" not in text, f"{tool} on {sample}"


async def test_every_tool_is_described(work_dir):
    """Models choose tools by these texts, and some clients accept only simple names."""
    from wireshark_mcp.server import create_server

    async with Client(create_server()) as client:
        tools = (await client.list_tools()).tools
        prompts = (await client.list_prompts()).prompts
        resources = (await client.list_resources()).resources
    assert prompts and resources
    assert len({t.name for t in tools}) == len(tools)
    for tool in tools:
        assert re.fullmatch(r"[a-z][a-z0-9_]{0,63}", tool.name)
        assert tool.description and 30 < len(tool.description) < 1500, tool.name
        assert tool.annotations and tool.annotations.read_only_hint is not None, tool.name
        for name, schema in tool.input_schema.get("properties", {}).items():
            assert schema.get("description"), f"{tool.name}.{name} has no description"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_start_does_not_ask_wmi():
    """platform.uname() must not reach a WMI service that may hang."""
    code = (
        "import sys, runpy; sys.argv = ['x', '--help']\n"
        "sys.modules.pop('_wmi', None)\n"
        "try: runpy.run_module('wireshark_mcp', run_name='__main__')\n"
        "except SystemExit: pass\n"
        "assert sys.modules['_wmi'] is None"
    )
    subprocess.run(
        [sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": SRC},
        check=True, timeout=20, stdout=subprocess.DEVNULL,
    )


RUNS_FOREVER = """
import asyncio
from wireshark_mcp import runner
real = runner.tie_to_server
def tie(proc):
    real(proc)
    print(proc.pid, flush=True)
runner.tie_to_server = tie
asyncio.run(runner.run("dumpcap", ["-i", r"\\Device\\NPF_Loopback", "-f", "tcp port 1", "-w", "-"]))
"""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_killed_server_leaves_no_programs(work_dir):
    import ctypes
    from ctypes import wintypes

    server = subprocess.Popen(
        [sys.executable, "-c", RUNS_FOREVER], env=server_env(work_dir), stdout=subprocess.PIPE
    )
    line = server.stdout.readline()
    kernel = ctypes.WinDLL("kernel32")
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x00100000, False, int(line))  # SYNCHRONIZE
    try:
        assert handle
        if kernel.WaitForSingleObject(handle, 1000) == 0:
            pytest.skip("no loopback adapter, or no right to capture")
        server.kill()
        assert kernel.WaitForSingleObject(handle, 5000) == 0, "dumpcap still runs"
    finally:
        server.kill()
        server.wait()
        server.stdout.close()
        kernel.CloseHandle(handle)
