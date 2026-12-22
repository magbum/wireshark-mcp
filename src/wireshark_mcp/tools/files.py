"""Facts about capture files and lists of them."""

from __future__ import annotations

import asyncio
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any

from mcp.server import MCPServer
from pydantic import Field

from .. import runner
from ..common import READ_ONLY, CaptureFile, Offset, number
from ..config import settings
from ..errors import WiresharkError
from ..paths import input_dir, input_file

CAPTURE_NAME = re.compile(
    r"\.(pcap|pcapng|cap|ntar|snoop|erf|etl|blf)(\.(gz|zst|lz4))?$", re.IGNORECASE
)
MAX_INTERFACES = 50
MAX_SCAN_SECONDS = 20
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _iso(seconds: int, fraction: str = "") -> str:
    text = (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{text}{'.' + fraction if fraction else ''}Z"


def _time(text: str) -> str | None:
    """'1700000000.010000' -> ISO time in UTC with the digits of the file kept."""
    found = re.match(r"(\d+)(?:\.(\d+))?$", text)
    if not found:
        return None
    try:
        return _iso(int(found[1]), found[2] or "")
    except OverflowError:
        return text


def _leading_number(text: str) -> int | float | None:
    """'20281.57 bytes/sec' -> 20281.57, 'n/a' -> None."""
    value = number(text.split(" ", 1)[0])
    return None if isinstance(value, str) else value


def _parse_capinfos(text: str) -> tuple[dict[str, str], list[str], list[dict[str, Any]]]:
    """Facts by label, comments and interfaces from the long report of capinfos."""
    facts: dict[str, str] = {}
    comments: list[str] = []
    interfaces: list[dict[str, Any]] = []
    # Not splitlines(): comments may hold other characters that it takes for line ends.
    for line in text.split("\n"):
        if re.match(r"Interface #\d+ info:", line):
            interfaces.append({})
        elif line.startswith(" ") and " = " in line and interfaces:
            label, _, value = line.strip().partition(" = ")
            interfaces[-1][re.sub(r"\W+", "_", label.lower())] = number(value)
        elif ":" in line and not line.startswith(" "):
            label, _, value = line.partition(":")
            if label == "Capture comment":
                comments.append(value.strip())
            else:
                facts.setdefault(label, value.strip())
    return facts, comments, interfaces


def _is_link(path: str) -> bool:
    """True for a symlink or a Windows junction (os.path.isjunction needs Python 3.12).

    The parent folder must be a resolved path.
    """
    return os.path.normcase(os.path.realpath(path)) != os.path.normcase(path)


def _scan(folder: Path, recursive: bool, name_contains: str) -> tuple[list[dict[str, Any]], bool]:
    found: list[tuple[int, dict[str, Any]]] = []
    wanted = name_contains.lower()
    stop_at = time.monotonic() + MAX_SCAN_SECONDS
    complete = True
    folder = folder.resolve()
    for root, dirs, names in os.walk(folder):
        # Links could lead out of the folder, and so out of the allowed folders.
        dirs[:] = [d for d in dirs if recursive and not _is_link(os.path.join(root, d))]
        for name in names:
            if not CAPTURE_NAME.search(name) or wanted not in name.lower():
                continue
            path = Path(root, name)
            try:
                if not path.resolve().is_relative_to(folder):
                    continue
                info = path.stat()
            except (OSError, RuntimeError):  # gone, not readable, or a loop of links
                continue
            found.append((info.st_mtime_ns, {
                "path": str(path),
                "size_bytes": info.st_size,
                "modified": _iso(int(info.st_mtime)),
            }))
        if time.monotonic() > stop_at:
            complete = False
            break
    found.sort(key=lambda item: item[0], reverse=True)
    return [item for _, item in found], complete


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def capture_info(file: CaptureFile) -> dict[str, Any]:
        """Basic facts about a capture file: type, number of packets, size, first and last time (UTC),
        rates, hashes, interfaces and comments. Call this first for an unknown file.
        cut_short tells that the file ends in the middle of a packet; the facts then cover the rest.
        """
        path = input_file(file)
        # Checked here: a damaged file still gives a report next to the error.
        result = await runner.run(
            "capinfos", ["-M", "-S", "-A", "-P", str(path)], check=False, cache_files=[path]
        )
        facts, comments, interfaces = _parse_capinfos(result.stdout)
        if "Number of packets" not in facts:
            raise WiresharkError(
                result.stderr[:2000] or f"{path} could not be read as a capture file."
            )

        def value(label: str) -> int | float | None:
            return _leading_number(facts.get(label, ""))

        snaplen = re.search(r"\d+", facts.get("Packet size limit", ""))
        info = {
            "file": str(path),
            "type": facts.get("File type"),
            "encapsulation": facts.get("File encapsulation"),
            "packets": value("Number of packets"),
            "file_size_bytes": path.stat().st_size,
            "data_size_bytes": value("Data size"),
            "snapshot_length": int(snaplen[0]) if snaplen else None,
            "duration_seconds": value("Capture duration"),
            "first_packet_time": _time(facts.get("Earliest packet time", "")),
            "last_packet_time": _time(facts.get("Latest packet time", "")),
            "strict_time_order": facts.get("Strict time order") == "True",
            "average_packet_size_bytes": value("Average packet size"),
            "packets_per_second": value("Average packet rate"),
            "bits_per_second": value("Data bit rate"),
            "sha256": facts.get("SHA256"),
            "sha1": facts.get("SHA1"),
            "capture_hardware": facts.get("Capture hardware"),
            "capture_os": facts.get("Capture oper-sys"),
            "capture_application": facts.get("Capture application"),
            "comments": comments,
            "interface_count": len(interfaces),
            "interfaces": interfaces[:MAX_INTERFACES],
            "cut_short": "cut short" in result.stderr,
        }
        if result.returncode:
            info["read_problem"] = result.stderr[:1000]
        return info

    @mcp.tool(annotations=READ_ONLY)
    async def list_capture_files(
        folder: Annotated[
            str, Field(description="Folder to look in. Empty means the server's work folder.")
        ] = "",
        recursive: Annotated[bool, Field(description="Also look in subfolders.")] = False,
        name_contains: Annotated[
            str, Field(description="Only files whose name contains this text, in any case.")
        ] = "",
        offset: Offset = 0,
        limit: Annotated[int, Field(ge=1, le=300, description="Most files to return.")] = 100,
    ) -> dict[str, Any]:
        """Capture files in a folder with size and time of change, newest first.
        Use it to find a file to analyse, or files made earlier by this server.
        Links that lead out of the folder are not followed.
        """
        path = input_dir(folder) if folder.strip() else settings().work_dir
        files, complete = await asyncio.to_thread(_scan, path, recursive, name_contains)
        answer = {
            "folder": str(path),
            "files": files[offset : offset + limit],
            "total": len(files),
            "offset": offset,
            "has_more": len(files) > offset + limit,
        }
        if answer["has_more"]:
            answer["next_offset"] = offset + limit
        if not complete:
            answer["note"] = "The folder is very large and was not searched completely."
        return answer
