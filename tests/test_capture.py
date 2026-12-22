"""Live tests record only the loopback adapter, and only the test's own UDP port."""

import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import ToolFailed

from wireshark_mcp import common, config, runner
from wireshark_mcp.tools import capture


def _loopback() -> str | None:
    """Device name of the loopback adapter when this user may capture on it."""
    try:
        found = [i for i in asyncio.run(capture._interfaces()) if i["loopback"]]
        if not found:
            return None
        probe = subprocess.run(
            [config.tool_path("dumpcap"), "-i", found[0]["device"], "-d", "-f", "udp port 9"],
            capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
        )
    except Exception:
        return None
    return found[0]["device"] if b"(000)" in probe.stdout else None


LOOPBACK = _loopback()
live = pytest.mark.skipif(LOOPBACK is None, reason="no loopback adapter or no right to capture")


class Traffic:
    """Sends datagrams on 127.0.0.1 to a port that belongs to the test."""

    def __init__(self) -> None:
        self.receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.receiver.bind(("127.0.0.1", 0))
        self.port = self.receiver.getsockname()[1]
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.filter = f"udp dst port {self.port} and host 127.0.0.1"

    def send(self, count: int, size: int = 100) -> None:
        for _ in range(count):
            self.sender.sendto(b"x" * size, ("127.0.0.1", self.port))

    async def keep_sending(self, seconds: float, size: int = 100) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.send(1, size)
            await asyncio.sleep(0.02)


@pytest.fixture
def traffic():
    made = Traffic()
    yield made
    made.receiver.close()
    made.sender.close()


@pytest.fixture(autouse=True)
def nothing_left_running():
    yield
    for session in capture._sessions.values():
        if session.proc.poll() is None:
            session.proc.terminate()
        session.done.wait(5)
    capture._sessions.clear()


async def packets_in(file) -> int:
    result = await runner.run("tshark", common.read_args(file) + ["-T", "fields", "-e", "udp.port"])
    assert "cut short" not in result.stderr
    return len(result.stdout.splitlines())


async def wait_for(call, capture_id, condition, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        [state] = (await call("capture_status", capture_id=capture_id))["captures"]
        if condition(state):
            return state
        await asyncio.sleep(0.2)
    raise AssertionError(state)


# --- without recording ---------------------------------------------------------------------


@live
async def test_list_interfaces(call):
    answer = await call("list_interfaces")
    assert answer["capture_allowed"] is True
    numbers = [i["number"] for i in answer["interfaces"]]
    assert numbers == list(range(1, len(numbers) + 1))
    [loop] = [i for i in answer["interfaces"] if i["device"] == LOOPBACK]
    assert loop["loopback"] and "127.0.0.1" in loop["addresses"]
    assert not any("\ufffd" in i["name"] for i in answer["interfaces"])


@live
async def test_interface_is_found_by_number_and_name(call):
    [loop] = [i for i in (await call("list_interfaces"))["interfaces"] if i["device"] == LOOPBACK]
    for wanted in (loop["number"], str(loop["number"]), loop["name"].upper(), loop["device"]):
        assert (await capture._find_interface(wanted))["device"] == LOOPBACK


async def test_cyrillic_interface_names(monkeypatch):
    text = '[{"\\\\Device\\\\NPF_{A}":{"friendly_name":"Беспроводная сеть","addrs":["fe80::1"],' \
           '"loopback":false}},{"lo":{"friendly_name":"","vendor_description":null}}]'

    async def fake(*args, **kwargs):
        return runner.Result(text, "", 0)

    monkeypatch.setattr(runner, "run", fake)
    assert (await capture._find_interface("беспроводная сеть"))["device"] == r"\Device\NPF_{A}"
    assert (await capture._find_interface("lo"))["name"] == "lo"
    with pytest.raises(capture.WiresharkError, match="1=Беспроводная сеть"):
        await capture._find_interface("rpcap://host/eth0")


async def test_interface_by_address_alias_and_part(monkeypatch):
    def entry(number, name, description, addresses, loopback=False):
        return {"number": number, "device": f"dev{number}", "name": name, "loopback": loopback,
                "description": description, "addresses": addresses}

    async def fake():
        return [
            entry(1, "Беспроводная сеть", "Intel Wi-Fi 6", ["192.168.1.5", "fe80::AB"]),
            entry(2, "Ethernet", "Realtek", ["169.254.0.1"]),
            entry(3, "Ethernet 2", "VirtualBox", []),
            entry(4, "Adapter for loopback traffic", "", ["127.0.0.1", "::1"], True),
        ]

    monkeypatch.setattr(capture, "_interfaces", fake)
    for wanted, number in [("lo", 4), ("Loopback", 4), ("127.0.0.1", 4), ("localhost", 4),
                           ("192.168.1.5", 1), ("fe80::ab", 1), ("беспровод", 1), ("wi-fi", 1),
                           ("ethernet", 2), ("virtualbox", 3), (3, 3)]:
        assert (await capture._find_interface(wanted))["number"] == number, wanted
    with pytest.raises(capture.WiresharkError, match="fits several.*2=Ethernet, 3=Ethernet 2$"):
        await capture._find_interface("ether")
    for wrong in ("9", "x", "", "rpcap://h/Ethernet", "TCP@127.0.0.1:5"):
        with pytest.raises(capture.WiresharkError, match=r"not an interface.*4=Adapter.*\(loopback\)"):
            await capture._find_interface(wrong)


async def test_ring_buffer_size_limit(call):
    with pytest.raises(ToolFailed, match="20001 MB of disk; the limit is 20000 MB"):
        await call("start_capture", interface="x", ring_files=3, max_file_mb=6667)


@live
async def test_validate_capture_filter(call):
    async def check(text):
        return await call("validate_capture_filter", capture_filter=text, interface=LOOPBACK)

    assert (await check("tcp port 443 and not host 10.0.0.1"))["valid"]
    for wrong in ("tcp.port == 443", "ip.addr==10.0.0.1", "http", "tls"):
        answer = await check(wrong)
        assert not answer["valid"] and "looks like a display filter" in answer["error"], wrong
    answer = await check("tcp portt 80")
    assert not answer["valid"] and "display filter" not in answer["error"]
    assert "syntax error" in answer["error"]
    assert not (await check("-D"))["valid"]
    with pytest.raises(ToolFailed, match="'nosuch' is not an interface"):
        await call("validate_capture_filter", capture_filter="tcp", interface="nosuch")


async def test_switched_off(call, monkeypatch):
    monkeypatch.setenv("WIRESHARK_MCP_ALLOW_CAPTURE", "0")
    config.settings.cache_clear()
    for tool in ("capture_packets", "start_capture"):
        with pytest.raises(ToolFailed, match="switched off"):
            await call(tool, interface="1")


async def test_time_limit_of_the_server(call, monkeypatch):
    monkeypatch.setenv("WIRESHARK_MCP_MAX_CAPTURE_SECONDS", "5")
    config.settings.cache_clear()
    with pytest.raises(ToolFailed, match="limit of 5 s"):
        await call("capture_packets", interface="1", seconds=6)
    with pytest.raises(ToolFailed, match="limit of 5 s"):
        await call("start_capture", interface="1", max_seconds=6)


async def test_unknown_id(call):
    assert (await call("capture_status")) == {"captures": []}
    for tool in ("capture_status", "stop_capture"):
        with pytest.raises(ToolFailed, match="no capture 'cap-x'"):
            await call(tool, capture_id="cap-x")


# --- recording -----------------------------------------------------------------------------


@live
async def test_bad_start_is_reported(call, traffic, work_dir):
    with pytest.raises(ToolFailed, match="looks like a display filter"):
        await call("start_capture", interface=LOOPBACK, capture_filter="udp.port == 5", max_seconds=5)
    with pytest.raises(ToolFailed, match="not an interface"):
        await call("start_capture", interface="nosuch", max_seconds=5)
    with pytest.raises(ToolFailed, match="ring_files"):
        await call("start_capture", interface=LOOPBACK, ring_files=1)
    assert (await call("capture_status")) == {"captures": []}


@live
async def test_capture_packets_until_count(call, traffic, tmp_path):
    target = tmp_path / "Запись.pcapng"
    sending = asyncio.create_task(traffic.keep_sending(12))
    answer = await call("capture_packets", interface=LOOPBACK, seconds=12, max_packets=20,
                        capture_filter=traffic.filter, output_path=str(target))
    sending.cancel()
    assert answer["state"] == "finished" and answer["packets"] == 20
    assert answer["elapsed_seconds"] < 11
    assert Path(answer["file"]) == target and await packets_in(target) == 20
    assert sum(answer["protocols"].values()) == 20


@live
async def test_capture_packets_until_time(call, traffic):
    answer = await call("capture_packets", interface=LOOPBACK, seconds=1,
                        capture_filter=traffic.filter)
    assert answer["packets"] == 0 and "No packet" in answer["note"]


@live
async def test_background_capture(call, traffic):
    begun = time.monotonic()
    started = await call("start_capture", interface=LOOPBACK, capture_filter=traffic.filter,
                         max_seconds=30)
    assert started["state"] == "running" and time.monotonic() - begun < 10
    traffic.send(30)
    state = await wait_for(call, started["capture_id"], lambda s: s["packets"] >= 30)
    assert state["state"] == "running"
    traffic.send(12)  # sent just before the stop, must still be in the file
    answer = await call("stop_capture", capture_id=started["capture_id"])
    assert answer["state"] == "stopped" and "note" not in answer
    assert answer["packets"] == 42 and await packets_in(answer["file"]) == 42
    assert answer["dropped"] == 0
    assert (await call("stop_capture", capture_id=started["capture_id"]))["packets"] == 42


@live
async def test_background_capture_takes_no_slot(call, traffic, samples, monkeypatch):
    monkeypatch.setenv("WIRESHARK_MCP_MAX_PROCESSES", "1")
    config.settings.cache_clear()
    monkeypatch.setattr(runner, "_slots", {})
    for _ in range(2):
        await call("start_capture", interface=LOOPBACK, capture_filter=traffic.filter,
                   max_seconds=20)
    rows, _ = await common.field_rows(samples["web"], ["frame.number"], limit=3)
    assert len(rows) == 3


@live
async def test_ends_at_time_limit(call, traffic):
    started = await call("start_capture", interface=LOOPBACK, capture_filter=traffic.filter,
                         max_seconds=1)
    state = await wait_for(call, started["capture_id"], lambda s: s["state"] != "running")
    assert state["state"] == "finished" and "error" not in state


@live
async def test_ring_buffer(call, traffic):
    started = await call("start_capture", interface=LOOPBACK, capture_filter=traffic.filter,
                         max_seconds=30, max_file_mb=1, ring_files=2)
    for _ in range(20):  # about 5 MB
        traffic.send(8, 32_000)
        await asyncio.sleep(0.1)
    answer = await call("stop_capture", capture_id=started["capture_id"])
    assert len(answer["files"]) == 2 and answer["size_bytes"] < 3_000_000
    assert sum([await packets_in(f) for f in answer["files"]]) == answer["packets"] > 20


@live
async def test_forced_end_leaves_readable_file(call, traffic, monkeypatch):
    monkeypatch.setattr(capture, "_ask_to_stop", lambda proc: proc.terminate())
    started = await call("start_capture", interface=LOOPBACK, capture_filter=traffic.filter,
                         max_seconds=30)
    traffic.send(25)
    await wait_for(call, started["capture_id"], lambda s: s["packets"] >= 25)
    answer = await call("stop_capture", capture_id=started["capture_id"])
    assert await packets_in(answer["file"]) == 25


def _alive(pid: int) -> bool:
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True
    import ctypes

    kernel = ctypes.windll.kernel32
    handle = kernel.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False
    running = kernel.WaitForSingleObject(handle, 0) == 0x102  # WAIT_TIMEOUT
    kernel.CloseHandle(handle)
    return running


SERVER = """
import sys
sys.modules.setdefault("_wmi", None)
import asyncio, time
from wireshark_mcp.tools import capture
async def main():
    s = await capture._begin(sys.argv[1], sys.argv[2], 25, 0, 1, None, True, None, False)
    print(s.proc.pid, flush=True)
asyncio.run(main())
if sys.argv[3] == "killed":
    time.sleep(60)
"""


@live
@pytest.mark.parametrize("how", ["exits", "killed"])
def test_no_orphan_after_server(how, traffic, work_dir):
    if how == "killed" and sys.platform != "win32":
        pytest.skip("only Windows ties the capture to a killed server; elsewhere the time limit does")
    env = {**os.environ, "PYTHONPATH": str(Path(capture.__file__).parents[2])}
    server = subprocess.Popen([sys.executable, "-c", SERVER, LOOPBACK, traffic.filter, how],
                              stdout=subprocess.PIPE, env=env)
    try:
        pid = int(server.stdout.readline())
        if how == "killed":
            assert _alive(pid)
            server.kill()
        server.wait(15)
        end = time.monotonic() + 8
        while _alive(pid) and time.monotonic() < end:
            time.sleep(0.1)
        assert not _alive(pid)
    finally:
        server.kill()
        server.stdout.close()
