"""Runs Wireshark programs: no shell, no blocking, bounded time, memory and concurrency."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import anyio

from .config import settings, tool_path
from .errors import WiresharkError

_CREATE_FLAGS = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
_CACHE_MAX_ENTRIES = 64
_CACHE_MAX_BYTES = 64 * 1024 * 1024

_slots: dict[bool, tuple[asyncio.AbstractEventLoop, asyncio.Semaphore]] = {}
_cache: OrderedDict[tuple, Result] = OrderedDict()


@dataclass(frozen=True)
class Result:
    stdout: str
    stderr: str
    returncode: int
    truncated: bool = False


def _semaphore(tool: str) -> asyncio.Semaphore:
    """tshark can take long; the quick programs have their own places and never wait for it."""
    slow = tool == "tshark"
    loop = asyncio.get_running_loop()
    if slow not in _slots or _slots[slow][0] is not loop:
        _slots[slow] = (loop, asyncio.Semaphore(settings().max_processes))
    return _slots[slow][1]


def child_env() -> dict[str, str]:
    env = dict(os.environ)
    if sys.platform != "win32":
        # Stable number and message formats for the parsers, without losing UTF-8.
        env["LC_ALL"] = "C.UTF-8" if sys.platform != "darwin" else "en_US.UTF-8"
    return env


_job: int | None = None


def tie_to_server(proc: subprocess.Popen) -> None:
    """Windows: let the system end ``proc`` when this server ends in any way, even when killed.

    Clients on Windows often just terminate their servers, and then atexit does not run.
    """
    global _job
    if sys.platform != "win32":
        return
    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("Basic", BasicLimits),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("Memory", ctypes.c_size_t * 4),
        ]

    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD
    ]
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    if _job is None:
        limits = ExtendedLimits()
        limits.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        _job = kernel.CreateJobObjectW(None, None)
        kernel.SetInformationJobObject(  # 9 = JobObjectExtendedLimitInformation
            _job, 9, ctypes.byref(limits), ctypes.sizeof(limits)
        )
    kernel.AssignProcessToJobObject(_job, int(proc._handle))


def _check_args(args: Sequence[str]) -> None:
    if any("\0" in a for a in args):
        raise WiresharkError("Arguments must not contain null characters.")
    if sum(len(a) + 3 for a in args) > 30_000:  # Windows allows 32,767 for a whole command
        raise WiresharkError("The request is too long. Use a shorter filter or fewer fields.")


async def kill(proc: asyncio.subprocess.Process) -> None:
    """End a process and wait for it, so that no orphan is left behind."""
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    # A cancelled call must still wait here: until the program is gone it keeps its files open.
    with anyio.move_on_after(5, shield=True):
        await proc.wait()


async def _read(stream: asyncio.StreamReader, limit: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    size = 0
    while chunk := await stream.read(65536):
        room = limit - size
        if len(chunk) > room:
            chunks.append(chunk[:room])
            return b"".join(chunks), True
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks), False


def clean_stderr(text: str) -> str:
    """Drop chatter so that error messages show the actual reason."""
    noise = ("Running as user", "Capturing on", "** (", "Packets captured:", "File: ")
    # Keep the indentation: tshark marks the bad part of a filter with ^~~ below it.
    lines = [ln.rstrip() for ln in text.replace("\r", "\n").split("\n")]
    return "\n".join(ln for ln in lines if ln and not ln.lstrip().startswith(noise))


def _cache_key(tool: str, args: Sequence[str], files: Sequence[Path]) -> tuple:
    # A browser keeps adding to its key log, and then more of the capture can be decrypted.
    prefix = "tls.keylog_file:"
    files = [*files, *(Path(a.removeprefix(prefix)) for a in args if a.startswith(prefix))]
    stats = [(str(f), f.stat().st_mtime_ns, f.stat().st_size) for f in files]
    return (tool, tuple(args), tuple(stats))


def _remember(key: tuple, result: Result) -> None:
    if len(result.stdout) > _CACHE_MAX_BYTES // 4:
        return
    _cache[key] = result
    _cache.move_to_end(key)
    total = sum(len(r.stdout) for r in _cache.values())
    while len(_cache) > _CACHE_MAX_ENTRIES or total > _CACHE_MAX_BYTES:
        _, old = _cache.popitem(last=False)
        total -= len(old.stdout)


async def run(
    tool: str,
    args: Sequence[str],
    *,
    timeout: float | None = None,
    stdin: bytes | None = None,
    check: bool = True,
    max_bytes: int | None = None,
    cache_files: Sequence[Path] | None = None,
) -> Result:
    """Run ``tool`` with ``args``.

    ``cache_files``: pass the capture file(s) read by a read-only command and the
    result is reused until one of them changes.
    ``check``: raise WiresharkError on a non-zero exit code. A capture that was cut
    short in the middle of a packet still gives a result, with the note in stderr.
    Output over the limit ends the process and sets ``truncated``.
    """
    args = [str(a) for a in args]
    _check_args(args)
    key = None
    if cache_files is not None and stdin is None:
        key = (_cache_key(tool, args, cache_files), max_bytes)
        if key in _cache:
            _cache.move_to_end(key)
            return _cache[key]

    exe = tool_path(tool)
    limit = max_bytes or settings().max_output_bytes
    seconds = timeout or settings().timeout

    async with _semaphore(tool):
        proc = await asyncio.create_subprocess_exec(
            exe,
            *args,
            stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(),
            creationflags=_CREATE_FLAGS,
        )
        tie_to_server(proc._transport.get_extra_info("subprocess"))

        async def feed() -> None:
            if stdin is None:
                return
            try:
                proc.stdin.write(stdin)
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                proc.stdin.close()

        async def collect_out() -> tuple[bytes, bool]:
            data, cut = await _read(proc.stdout, limit)
            if cut:
                await kill(proc)
            return data, cut

        async def collect_err() -> bytes:
            # Keep reading after the limit: a full pipe would block the process.
            data, cut = await _read(proc.stderr, 1024 * 1024)
            while cut and await proc.stderr.read(65536):
                pass
            return data

        try:
            async with asyncio.timeout(seconds):
                (out, truncated), err, _ = await asyncio.gather(
                    collect_out(), collect_err(), feed()
                )
                await proc.wait()
        except TimeoutError:
            raise WiresharkError(
                f"{tool} did not finish in {seconds:g} s and was stopped. Narrow the display "
                "filter, cut the file with slice_capture, or raise WIRESHARK_MCP_TIMEOUT."
            ) from None
        finally:
            await kill(proc)

    result = Result(
        stdout=out.decode("utf-8", "replace").replace("\r\n", "\n"),
        stderr=clean_stderr(err.decode("utf-8", "replace")),
        returncode=proc.returncode or 0,
        truncated=truncated,
    )
    usable = result.returncode == 0 or truncated or "cut short" in result.stderr
    if check and not usable:
        raise WiresharkError(
            result.stderr[:4000] or f"{tool} failed with exit code {result.returncode}."
        )
    if key is not None and usable:
        _remember(key, result)
    return result


@dataclass(frozen=True)
class Lines:
    lines: list[str]
    more: bool  # True when at least one further line exists after the last one returned
    stderr: str


async def run_lines(
    tool: str,
    args: Sequence[str],
    *,
    offset: int = 0,
    limit: int = 100,
    timeout: float | None = None,
) -> Lines:
    """Return lines ``offset`` .. ``offset + limit`` of the output, then stop the program.

    tshark's ``-c`` counts packets read, not packets matched, so paging through a
    filtered list is done here. A page near the start of a huge file returns at once.
    """
    args = [str(a) for a in args]
    _check_args(args)
    seconds = timeout or settings().timeout
    kept: list[str] = []
    more = False
    size = 0

    async with _semaphore(tool):
        proc = await asyncio.create_subprocess_exec(
            tool_path(tool),
            *args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(),
            creationflags=_CREATE_FLAGS,
            limit=16 * 1024 * 1024,
        )
        tie_to_server(proc._transport.get_extra_info("subprocess"))

        async def collect() -> None:
            nonlocal more, size
            seen = 0
            while raw := await proc.stdout.readline():
                if seen >= offset + limit or size > settings().max_output_bytes:
                    more = True
                    await kill(proc)
                    return
                if seen >= offset:
                    size += len(raw)
                    kept.append(raw.decode("utf-8", "replace").rstrip("\r\n"))
                seen += 1

        async def collect_err() -> bytes:
            data, cut = await _read(proc.stderr, 1024 * 1024)
            while cut and await proc.stderr.read(65536):
                pass
            return data

        try:
            async with asyncio.timeout(seconds):
                _, err = await asyncio.gather(collect(), collect_err())
                await proc.wait()
        except TimeoutError:
            raise WiresharkError(
                f"{tool} did not finish in {seconds:g} s and was stopped. Narrow the display "
                "filter, cut the file with slice_capture, or raise WIRESHARK_MCP_TIMEOUT."
            ) from None
        except ValueError:
            raise WiresharkError("One line of the output is too long to return.") from None
        finally:
            await kill(proc)

    text = clean_stderr(err.decode("utf-8", "replace"))
    if proc.returncode and not more and "cut short" not in text:
        raise WiresharkError(text[:4000] or f"{tool} failed with exit code {proc.returncode}.")
    return Lines(kept, more, text)


def clear_cache() -> None:
    _cache.clear()
