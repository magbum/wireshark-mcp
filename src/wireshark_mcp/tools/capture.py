"""Live capture with dumpcap. Every capture has a limit on time and file size."""

from __future__ import annotations

import asyncio
import atexit
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

from mcp.server import MCPServer
from pydantic import Field

from .. import paths, runner
from ..common import COLUMNS, LIVE, READ_ONLY, OutputPath, Overwrite
from ..config import settings, tool_path
from ..errors import WiresharkError
from .edit import capture_facts

MAX_RUNNING = 8
MAX_REMEMBERED = 50
MAX_RING_MB = 20_000
START_TIMEOUT = 20.0

Interface = Annotated[
    str | int,
    Field(description="Number, name or address from list_interfaces, a unique part of a name, or "
                      "'loopback' for traffic inside this computer."),
]
CaptureFilter = Annotated[
    str,
    Field(description="Capture filter in BPF syntax, e.g. 'tcp port 443 and host 10.0.0.1'. "
                      "This is not the display filter syntax. Empty records everything."),
]
MaxFileMb = Annotated[int, Field(ge=1, le=10_000, description="Largest size of one file in MB.")]
Snaplen = Annotated[
    int | None,
    Field(ge=1, le=262144, description="Keep only this many bytes of each packet."),
]
Promiscuous = Annotated[
    bool, Field(description="Also record traffic that is not addressed to this computer.")
]

_BPF_HINT = (
    "Capture filters use BPF syntax, which differs from display filters: write 'tcp port 443' "
    "(not tcp.port == 443), 'host 10.0.0.1' (not ip.addr == 10.0.0.1), 'udp port 53' (not dns), "
    "'src host X' (not ip.src == X). Display filters work after the capture, on the file."
)
_LOOKS_LIKE_DISPLAY_FILTER = re.compile(
    r"==|\bcontains\b|\bmatches\b|\beq\b"
    r"|\b(frame|eth|ip|ipv6|tcp|udp|icmp|arp|dns|http2?|tls|dhcp|quic|smb2?)\.[a-z]"
    r"|^\s*!?\s*(dns|https?|http2|tls|ssl|dhcp|quic|smb2?|ftp|ssh|icmpv6)\b",
    re.IGNORECASE,
)


# --- interfaces and filters ----------------------------------------------------------------


async def _interfaces() -> list[dict[str, Any]]:
    result = await runner.run("dumpcap", ["-D", "-M"], timeout=30)
    try:
        entries = [next(iter(item.items())) for item in json.loads(result.stdout or "[]")]
    except (ValueError, AttributeError, StopIteration):
        raise WiresharkError("dumpcap gave an unexpected interface list. Update Wireshark.") from None
    return [
        {
            "number": position,
            "device": device,
            "name": info.get("friendly_name") or device,
            "description": info.get("vendor_description") or "",
            "addresses": info.get("addrs") or [],
            "loopback": bool(info.get("loopback")),
        }
        for position, (device, info) in enumerate(entries, 1)
    ]


async def _find_interface(wanted: str | int) -> dict[str, Any]:
    """Only listed interfaces are accepted: dumpcap would also take pipes and remote hosts."""
    known = await _interfaces()
    if not known:
        raise WiresharkError(
            "No capture interface was found. On Windows install Npcap; on Linux and macOS the "
            "user needs the right to capture (group 'wireshark', or ChmodBPF)."
        )
    text = str(wanted).strip().casefold()
    for key in ("device", "name", "number"):
        for item in known:
            if str(item[key]).casefold() == text:
                return item
    by_address = [i for i in known if text in map(str.casefold, i["addresses"])]
    if text in ("lo", "loopback", "localhost", "127.0.0.1", "::1"):
        found = [i for i in known if i["loopback"]]
    elif by_address:
        found = by_address
    elif len(text) > 1 and not text.isdigit():
        found = [i for i in known if text in f"{i['name']}\n{i['description']}".casefold()]
    else:
        found = []
    if len(found) == 1:
        return found[0]
    names = ", ".join(
        f"{i['number']}={i['name']}{' (loopback)' if i['loopback'] else ''}" for i in found or known
    )
    problem = "fits several interfaces" if found else "is not an interface"
    raise WiresharkError(f"{str(wanted)!r} {problem}. Available: {names}")


def _explain(message: str, capture_filter: str) -> str:
    """Add what to do about it to an error message of dumpcap."""
    message = message.replace("dumpcap: ", "").strip()
    lower = message.lower()
    if "invalid capture filter" in lower:
        reason = re.search(r"valid capture filter \((.+)\)\.", message)
        text = f"Invalid capture filter {capture_filter!r}: {reason[1] if reason else message}."
        if _LOOKS_LIKE_DISPLAY_FILTER.search(capture_filter):
            text += " This looks like a display filter. " + _BPF_HINT
        return text
    if "permission" in lower or "access is denied" in lower or "not permitted" in lower:
        message += (
            "\nThe server's user has no right to capture. On Windows run it as administrator or "
            "reinstall Npcap without the administrator-only option; on Linux add the user to the "
            "group 'wireshark'."
        )
    return message or "dumpcap failed without a message."


def _check_allowed() -> None:
    if not settings().allow_capture:
        raise WiresharkError(
            "Live capture is switched off on this server (WIRESHARK_MCP_ALLOW_CAPTURE=0). "
            "Existing capture files can still be analysed."
        )


def _check_seconds(seconds: int) -> None:
    longest = settings().max_capture_seconds
    if seconds > longest:
        raise WiresharkError(
            f"{seconds} s is over this server's limit of {longest} s "
            "(WIRESHARK_MCP_MAX_CAPTURE_SECONDS)."
        )


# --- ending dumpcap ------------------------------------------------------------------------

# Windows has no SIGINT for another process. A console event works, but only from a process on
# the same console, and dumpcap has its own hidden one. This helper joins it for a moment.
_SEND_BREAK = """
import ctypes, sys
k = ctypes.windll.kernel32
k.FreeConsole()
if k.AttachConsole(int(sys.argv[1])):
    k.GenerateConsoleCtrlEvent(1, 0)
"""


def _ask_to_stop(proc: subprocess.Popen) -> None:
    if sys.platform != "win32":
        proc.send_signal(signal.SIGINT)
        return
    subprocess.run(
        [sys.executable, "-I", "-S", "-c", _SEND_BREAK, str(proc.pid)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.DETACHED_PROCESS,
        timeout=10,
    )


# --- sessions ------------------------------------------------------------------------------


class Session:
    """One dumpcap process. A thread follows its messages, independent of any event loop."""

    def __init__(self, interface: dict, capture_filter: str, target: Path, args: list[str]) -> None:
        self.id = f"cap-{uuid.uuid4().hex[:8]}"
        self.interface = interface
        self.capture_filter = capture_filter
        self.target = target
        self.packets = 0
        self.dropped: int | None = None
        self.stopped_by_user = False
        self.forced = False
        self.messages: list[str] = []
        self.files: list[Path] = []
        self.opened = threading.Event()  # recording has begun, or dumpcap has ended
        self.done = threading.Event()
        self.started = time.time()
        self.ended: float | None = None
        self._stop_lock = threading.Lock()
        self.proc = subprocess.Popen(
            [tool_path("dumpcap"), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=runner.child_env(),
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        runner.tie_to_server(self.proc)
        threading.Thread(target=self._follow, name=self.id, daemon=True).start()

    def _follow(self) -> None:
        rest = b""
        with self.proc.stderr as stream:
            while chunk := os.read(stream.fileno(), 65536):
                *lines, rest = re.split(rb"[\r\n]", rest + chunk)
                for line in lines:
                    self._message(line.decode("utf-8", "replace").strip())
                # The running count has no line end after it.
                if re.fullmatch(rb"Packets: \d+ ", rest):
                    self._message(rest.decode().strip())
        self._message(rest.decode("utf-8", "replace").strip())
        self.proc.wait()
        self.ended = time.time()
        self.done.set()
        self.opened.set()

    def _message(self, line: str) -> None:
        # On a change of file the name follows the running count on the same line.
        if name := re.fullmatch(r"(?:Packets: \d+ )?File: (.+)", line):
            self.files.append(Path(name[1]))
            self.opened.set()
        elif count := re.match(r"Packets(?: captured)?: (\d+)", line):
            self.packets = int(count[1])
        elif line.startswith("Packets received/dropped"):
            if counts := re.search(r": \d+/(\d+) \(", line):
                self.dropped = int(counts[1])
        elif line and not line.startswith("Capturing on") and len(self.messages) < 50:
            self.messages.append(line)

    def stop(self) -> None:
        """End the capture so that the file is complete. Blocks; call it in a thread."""
        with self._stop_lock:
            if self.done.is_set():
                return
            self.stopped_by_user = True
            time.sleep(0.5)  # packets reach dumpcap with a short delay
            try:
                _ask_to_stop(self.proc)
            except (OSError, subprocess.SubprocessError):
                pass
            if not self.done.wait(8):
                self.forced = True
                self.proc.terminate()
                self.done.wait(5)

    def error(self) -> str | None:
        if self.done.is_set() and self.proc.returncode and not self.stopped_by_user:
            return _explain("\n".join(self.messages), self.capture_filter)
        return None

    def report(self) -> dict[str, Any]:
        files = [f for f in dict.fromkeys(self.files) if f.exists()]  # a ring removes old files
        if not self.done.is_set():
            state = "running"
        elif self.error():
            state = "failed"
        else:
            state = "stopped" if self.stopped_by_user else "finished"
        answer: dict[str, Any] = {
            "capture_id": self.id,
            "state": state,
            "interface": self.interface["name"],
            "capture_filter": self.capture_filter,
            "packets": self.packets,
            "elapsed_seconds": round((self.ended or time.time()) - self.started, 1),
            "size_bytes": sum(f.stat().st_size for f in files),
            "file": str(files[-1]) if files else None,
        }
        if len(files) > 1:
            answer["files"] = [str(f) for f in files]
        if self.dropped is not None:
            answer["dropped"] = self.dropped
        if self.error():
            answer["error"] = self.error()
        if self.forced:
            answer["note"] = "dumpcap had to be killed; the last packets may be missing."
        return answer


_sessions: dict[str, Session] = {}


@atexit.register
def _end_all() -> None:
    for session in _sessions.values():
        if session.proc.poll() is None:
            session.proc.terminate()


def _remember(session: Session) -> None:
    _sessions[session.id] = session
    finished = [key for key, s in _sessions.items() if s.done.is_set()]
    for key in finished[: max(0, len(_sessions) - MAX_REMEMBERED)]:
        del _sessions[key]


def _session(capture_id: str) -> Session:
    if capture_id not in _sessions:
        known = ", ".join(_sessions) or "none"
        raise WiresharkError(f"There is no capture {capture_id!r}. Known captures: {known}.")
    return _sessions[capture_id]


async def _wait(event: threading.Event, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while not event.is_set():
        if time.monotonic() > end:
            return False
        await asyncio.sleep(0.05)
    return True


async def _begin(
    interface: str | int,
    capture_filter: str,
    seconds: int,
    max_packets: int,
    max_file_mb: int,
    snaplen: int | None,
    promiscuous: bool,
    output_path: str | None,
    overwrite: bool,
    ring_files: int = 0,
) -> Session:
    """Start dumpcap and return when it records; raise when it cannot."""
    _check_allowed()
    _check_seconds(seconds)
    if "\0" in capture_filter:
        raise WiresharkError("The capture filter contains a null character.")
    chosen = await _find_interface(interface)
    if sum(not s.done.is_set() for s in _sessions.values()) >= MAX_RUNNING:
        raise WiresharkError(f"{MAX_RUNNING} captures are running already. Stop one first.")
    target = paths.output_file(output_path, "capture", ".pcapng", overwrite)
    capture_filter = capture_filter.strip()

    args = ["-i", chosen["device"], "-w", str(target), "-a", f"duration:{seconds}"]
    size = f"filesize:{max_file_mb * 1000}"
    if ring_files:
        args += ["-b", size, "-b", f"files:{ring_files}"]
    else:
        args += ["-a", size]
    if max_packets:
        args += ["-c", str(max_packets)]
    if capture_filter:
        args += ["-f", capture_filter]
    if snaplen:
        args += ["-s", str(snaplen)]
    if not promiscuous:
        args.append("-p")

    try:
        session = Session(chosen, capture_filter, target, args)
    except OSError as error:
        raise WiresharkError(f"dumpcap could not be started: {error}") from None
    _remember(session)
    begun = False
    try:
        if not await _wait(session.opened, START_TIMEOUT):
            raise WiresharkError(f"dumpcap did not begin to record in {START_TIMEOUT:g} s.")
        if error := session.error():
            raise WiresharkError(error)
        begun = True
    finally:
        if not begun:  # also when the client cancelled the call
            if session.proc.poll() is None:
                session.proc.terminate()
            _sessions.pop(session.id, None)
    return session


async def _final_report(session: Session) -> dict[str, Any]:
    """The report of an ended capture, with the numbers read from the files themselves."""
    answer = session.report()
    files = [Path(f) for f in answer.get("files") or [answer["file"]] if f]
    if files:
        facts = await capture_facts(files)
        answer["packets"] = sum(f["packets"] for f in facts)
        answer["size_bytes"] = sum(f["size_bytes"] for f in facts)
    return answer


async def _protocols(file: Path) -> dict[str, int]:
    """Packets per protocol, from the first packets of the file."""
    result = await runner.run(
        "tshark",
        ["-r", str(file), "-n", "-c", "5000", "-o", COLUMNS, "-T", "fields", "-e", "_ws.col.protocol"],
        check=False,
    )
    counts = Counter(line.strip() for line in result.stdout.splitlines() if line.strip())
    return dict(counts.most_common(10))


# --- tools ---------------------------------------------------------------------------------


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def list_interfaces() -> dict[str, Any]:
        """List the network interfaces that can be captured, with their addresses.
        Use it first to choose the interface for capture_packets or start_capture.
        """
        return {"interfaces": await _interfaces(), "capture_allowed": settings().allow_capture}

    @mcp.tool(annotations=READ_ONLY)
    async def validate_capture_filter(
        capture_filter: Annotated[str, Field(min_length=1, description="BPF filter to check.")],
        interface: Annotated[
            str | int | None,
            Field(description="Interface to check for; some filters fit only some link types."),
        ] = None,
    ) -> dict[str, Any]:
        """Check a capture filter (BPF syntax) without recording anything.
        Capture filters differ from display filters; for those use validate_display_filter.
        """
        if interface is not None:
            chosen = await _find_interface(interface)
        else:
            known = await _interfaces()
            in_use = [i for i in known if i["addresses"] and not i["loopback"]]
            if not known:
                raise WiresharkError("No capture interface was found to check the filter with.")
            chosen = (in_use or known)[0]
        result = await runner.run(
            "dumpcap", ["-i", chosen["device"], "-d", "-f", capture_filter], timeout=30, check=False
        )
        answer: dict[str, Any] = {
            "valid": True, "capture_filter": capture_filter, "interface": chosen["name"]
        }
        # dumpcap prints the compiled program, or a message; its exit code is 0 in both cases.
        if re.search(r"^\(000\)", result.stdout, re.MULTILINE):
            return answer
        problem = _explain(result.stderr, capture_filter)
        if "invalid capture filter" not in problem.lower():
            raise WiresharkError(problem)
        return {**answer, "valid": False, "error": problem}

    @mcp.tool(annotations=LIVE)
    async def capture_packets(
        interface: Interface,
        seconds: Annotated[int, Field(ge=1, description="How long to record.")] = 10,
        max_packets: Annotated[
            int, Field(ge=1, le=10_000_000, description="Stop after this many packets.")
        ] = 10_000,
        capture_filter: CaptureFilter = "",
        max_file_mb: MaxFileMb = 100,
        snaplen: Snaplen = None,
        promiscuous: Promiscuous = True,
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Record live traffic for a short time, wait for the end and return the new file.
        For more than about 30 seconds, or to do something meanwhile, use start_capture.
        """
        session = await _begin(
            interface, capture_filter, seconds, max_packets, max_file_mb, snaplen, promiscuous,
            output_path, overwrite,
        )
        try:
            if not await _wait(session.done, seconds + 15):
                await asyncio.to_thread(session.stop)
        finally:
            if not session.done.is_set():  # the client cancelled the call
                session.stopped_by_user = True
                session.proc.terminate()
        if error := session.error():
            raise WiresharkError(error)
        answer = await _final_report(session)
        if answer["packets"]:
            answer["protocols"] = await _protocols(Path(answer["file"]))
        else:
            answer["note"] = "No packet was seen. Check the interface and the capture filter."
        return answer

    @mcp.tool(annotations=LIVE)
    async def start_capture(
        interface: Interface,
        capture_filter: CaptureFilter = "",
        max_seconds: Annotated[
            int, Field(ge=1, description="The capture ends by itself after this time.")
        ] = 300,
        max_packets: Annotated[
            int, Field(ge=0, description="Stop after this many packets; 0 means no such limit.")
        ] = 0,
        max_file_mb: MaxFileMb = 100,
        ring_files: Annotated[
            int,
            Field(ge=0, le=1000,
                  description="Ring buffer: when a file is full begin a new one and keep only this "
                              "many of the newest. 0 means one file, and stop when it is full."),
        ] = 0,
        snaplen: Snaplen = None,
        promiscuous: Promiscuous = True,
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Start recording live traffic in the background and return a capture_id at once.
        Then reproduce the problem, look at capture_status, and end with stop_capture.
        """
        if ring_files == 1:
            raise WiresharkError("ring_files must be 0 (no ring buffer) or at least 2.")
        if ring_files * max_file_mb > MAX_RING_MB:
            raise WiresharkError(
                f"{ring_files} files of {max_file_mb} MB could fill {ring_files * max_file_mb} MB "
                f"of disk; the limit is {MAX_RING_MB} MB. Lower ring_files or max_file_mb."
            )
        session = await _begin(
            interface, capture_filter, max_seconds, max_packets, max_file_mb, snaplen, promiscuous,
            output_path, overwrite, ring_files,
        )
        return session.report()

    @mcp.tool(annotations=READ_ONLY)
    async def capture_status(
        capture_id: Annotated[
            str, Field(description="Id from start_capture. Empty lists all captures.")
        ] = "",
    ) -> dict[str, Any]:
        """Show how background captures are doing: state, packets, size and file.
        The file of a running capture can already be read, except for the newest packets.
        """
        chosen = [_session(capture_id)] if capture_id else list(_sessions.values())
        return {"captures": [session.report() for session in chosen]}

    @mcp.tool(annotations=LIVE)
    async def stop_capture(
        capture_id: Annotated[str, Field(description="Id from start_capture.")],
    ) -> dict[str, Any]:
        """End a background capture and return its finished file, ready for analysis."""
        session = _session(capture_id)
        await asyncio.to_thread(session.stop)
        if not session.done.is_set():
            raise WiresharkError("dumpcap does not end. It will stop at its own time limit.")
        return await _final_report(session)
