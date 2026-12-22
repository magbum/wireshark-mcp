"""Tools that make new capture files from existing ones. The input file is never changed."""

from __future__ import annotations

import asyncio
import hashlib
import math
import mimetypes
import os
import re
import shutil
import unicodedata
import uuid
from collections.abc import Callable, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import unquote

from mcp.server import MCPServer
from pydantic import Field

from .. import paths, runner
from ..common import (
    SEP,
    WRITES_FILE,
    CaptureFile,
    DecodeAs,
    DisplayFilter,
    KeylogFile,
    OutputPath,
    Overwrite,
    field_rows,
    number,
    read_args,
    unescape,
)
from ..config import settings
from ..errors import WiresharkError

MAX_SPLIT_FILES = 5000
MAX_LISTED = 100
MAX_RANGES = 512  # editcap ignores further packet ranges and only prints a warning
MAX_BATCHES = 80

_COMPRESSED = (".gz", ".zst", ".lz4")
_FORMAT_SUFFIX = {
    "pcapng": ".pcapng",
    "pcap": ".pcap",
    "nsecpcap": ".pcap",
    "snoop": ".snoop",
    "netmon2": ".cap",
    "ngsniffer": ".enc",
    "lanalyzer": ".tr1",
    "k12text": ".txt",
}
_ENCAPSULATIONS = {
    "ethernet": "ether",
    "raw-ip": "rawip",
    "raw-ipv4": "rawip4",
    "raw-ipv6": "rawip6",
    "wifi": "ieee-802-11",
    "wifi-radiotap": "ieee-802-11-radiotap",
    "linux-sll": "linux-sll",
    "ppp": "ppp",
    "null-loopback": "null",
    "bluetooth-hci": "bluetooth-hci",
    "usb-linux": "usb-linux",
}
_TIME_CHANGING_FORMATS = {
    "k12text": "k12text stores only the time of day, so the date is lost",
    "lanalyzer": "lanalyzer lets the recording begin at midnight",
}
# Each holds the numbers of the frames that a message was put together from.
_REASSEMBLY_FIELDS = (
    "tcp.segment", "ip.fragment", "ipv6.fragment", "tls.segment", "tls.handshake.fragment",
    "dtls.fragment", "sctp.fragment", "http2.body.fragment", "smtp.data.fragment",
    "dcerpc.fragment", "smb_pipe.fragment", "wlan.fragment", "isakmp.fragment",
    "eap.tls.fragment", "gsm_sms.fragment", "sccp.msg.fragment", "mp2t.msg.fragment",
)
_CUT_SHORT_NOTE = "An input file ends in the middle of a packet; all whole packets were kept."
_SECONDS = re.compile(r"\+?\d{1,11}(\.\d{1,9})?")
_ISO = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)?")
_KEYLOG_LINE = re.compile(r"[A-Z][A-Z0-9_]+ [0-9a-fA-F]+ [0-9a-fA-F]+\s*|RSA Session-ID:.+")


# --- facts about capture files -------------------------------------------------------------


async def capture_facts(files: Sequence[Path]) -> list[dict[str, Any]]:
    """Packet count, size and duration of each file."""
    facts = []
    for start in range(0, len(files), 50):  # Windows limits the length of a command line
        group = [str(f) for f in files[start:start + 50]]
        # -T table, -M plain numbers, -r no header; then the columns.
        result = await runner.run("capinfos", ["-T", "-M", "-r", "-c", "-s", "-u", *group])
        for line in result.stdout.splitlines():
            _, packets, size, duration = line.rsplit("\t", 3)
            seconds = number(duration)
            facts.append({
                "packets": int(packets),
                "size_bytes": int(size),
                "duration_seconds": seconds if isinstance(seconds, (int, float)) else 0,
            })
    return facts


def _file_format(target: Path) -> str:
    """The format that fits the file name; pcapng unless it says pcap."""
    name = target.name.lower()
    for ending in _COMPRESSED:
        name = name.removesuffix(ending)
    return "pcap" if name.endswith((".pcap", ".cap")) else "pcapng"


def _need_pcapng(target: Path, what: str) -> None:
    if _file_format(target) != "pcapng":
        raise WiresharkError(f"Only pcapng files can hold {what}. Use an output name with .pcapng.")


_deletions: set[asyncio.Task] = set()  # asyncio itself keeps no strong reference to a task


async def _delete(path: Path) -> None:
    for _ in range(100):
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
            return
        except OSError:  # Windows: a program that is just ending still holds it
            await asyncio.sleep(0.05)


async def _discard(*temporary: Path) -> None:
    """Delete temporary files and folders, also when the client cancelled the call."""
    tasks = [asyncio.create_task(_delete(path)) for path in temporary]
    for task in tasks:
        _deletions.add(task)
        task.add_done_callback(_deletions.discard)
    await asyncio.shield(asyncio.gather(*tasks))


async def _write(
    tool: str,
    args: Callable[[Path], list[str]],
    target: Path,
    stdin: bytes | None = None,
    sort: bool = False,
) -> tuple[dict[str, Any], str]:
    """Run ``tool`` into a temporary file and move it to ``target`` when it is good.

    So a failed command neither destroys an existing file nor leaves half a file.
    ``sort`` puts the packets in order of time when they are not.
    Returns the facts about the new file and the messages of the program.
    """
    # The ending stays the same because it selects compression.
    temp = target.with_name(f".{uuid.uuid4().hex[:8]}-{target.name[-100:]}")
    in_order = temp.with_name(f".sorted{temp.name}")
    try:
        result = await runner.run(tool, args(temp), stdin=stdin, check=False)
        cut_short = "cut short" in result.stderr
        if not temp.exists() or (result.returncode and not cut_short):
            text = result.stderr.replace(str(temp), str(target))
            raise WiresharkError(text[:4000] or f"{tool} failed with code {result.returncode}.")
        if sort:
            order = await runner.run("capinfos", ["-T", "-M", "-r", "-o", str(temp)])
            if order.stdout.rstrip().endswith("False"):
                await runner.run("reordercap", [str(temp), str(in_order)])
                os.replace(in_order, temp)
        [facts] = await capture_facts([temp])
        try:
            os.replace(temp, target)
        except OSError as error:
            raise WiresharkError(
                f"Cannot write {target}: {error.strerror}. Is it open in another program?"
            ) from None
    finally:
        await _discard(temp, in_order)
    answer: dict[str, Any] = {"output": str(target), **facts}
    if cut_short:
        answer["note"] = _CUT_SHORT_NOTE
    elif not facts["packets"]:
        answer["note"] = "The new file holds no packets."
    return answer, result.stderr


def _target(source: Path, output_path: str | None, what: str, suffix: str, overwrite: bool) -> Path:
    target = paths.output_file(output_path, f"{source.stem}-{what}", suffix, overwrite)
    paths.not_same_file(source, target)
    return target


async def _time(value: str, source: Path) -> str:
    """A time for editcap. Small numbers count from the first packet, as in packet lists."""
    value = value.strip()
    if _ISO.fullmatch(value):
        return value.replace(" ", "T")
    if not _SECONDS.fullmatch(value):
        raise WiresharkError(
            f"Bad time {value!r}. Use seconds from the first packet such as '12.5', seconds since "
            "1970 such as '1700000000.5', or ISO form such as '2026-01-31T12:00:00Z' (without Z or "
            "an offset it is local time)."
        )
    seconds = Decimal(value)
    if value.startswith("+") or seconds < 100_000_000:
        rows, _ = await field_rows(source, ["frame.time_epoch"], limit=1)
        if not rows:
            raise WiresharkError("The capture holds no packets.")
        seconds += Decimal(rows[0]["frame.time_epoch"])
    return f"{seconds:f}"


async def _extent(source: Path) -> str:
    """What packets and times a file covers, in words."""
    options = ["-T", "-M", "-r", "-c", "-u", "-S", "-a", "-e"]
    result = await runner.run("capinfos", [*options, str(source)])
    _, packets, duration, start, end = result.stdout.splitlines()[0].rsplit("\t", 4)
    if packets == "0":
        return "The input file is empty too."
    return (
        f"The input file has {packets} packets and covers {duration} seconds, "
        f"from {start} to {end} (seconds since 1970)."
    )


# --- packets chosen by a display filter ----------------------------------------------------


async def _reassembled_from(args: list[str]) -> tuple[dict[int, set[int]], runner.Result]:
    """For each packet that tshark shows with ``args``: the packets its content came from."""
    options = ["-T", "fields", "-e", "frame.number"]
    for name in _REASSEMBLY_FIELDS:
        options += ["-e", name]
    result = await runner.run("tshark", [*args, *options], check=False)
    if result.returncode and not result.truncated and "cut short" not in result.stderr:
        raise WiresharkError(result.stderr[:4000] or "tshark could not read the file.")
    found = {}
    for line in result.stdout.splitlines():
        frame, _, parts = line.partition("\t")
        found[int(frame)] = {int(part) for part in re.findall(r"\d+", parts)}
    return found, result


def _ranges(frames: Sequence[int]) -> list[str]:
    """[1, 2, 3, 7] -> ['1-3', '7-7']"""
    ranges: list[list[int]] = []
    for frame in frames:
        if ranges and frame == ranges[-1][1] + 1:
            ranges[-1][1] = frame
        else:
            ranges.append([frame, frame])
    return [f"{first}-{last}" for first, last in ranges]


async def _save_ranges(source: Path, ranges: list[str], target: Path) -> dict[str, Any]:
    """Write the given packet ranges, with several editcap runs when there are many."""
    batches = [ranges[i:i + MAX_RANGES] for i in range(0, len(ranges), MAX_RANGES)]

    def pick(batch: list[str], form: str, out: Path) -> list[str]:
        return ["-r", "-F", form, str(source), str(out), *batch]

    if len(batches) == 1:
        answer, _ = await _write(
            "editcap", lambda out: pick(batches[0], _file_format(target), out), target
        )
        return answer
    folder = target.with_name(f".parts-{uuid.uuid4().hex[:8]}")
    folder.mkdir()
    try:
        parts = [folder / f"{i}.pcapng" for i in range(len(batches))]
        # Wait for all of them, so that none still writes when the folder is removed.
        results = await asyncio.gather(
            *(runner.run("editcap", pick(b, "pcapng", p)) for b, p in zip(batches, parts)),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, BaseException):
                raise result
        answer, _ = await _write(
            "mergecap",
            lambda out: ["-a", "-F", _file_format(target), "-w", str(out), *map(str, parts)],
            target,
        )
        return answer
    finally:
        await _discard(folder)


# --- carved files --------------------------------------------------------------------------

_MAGIC = [
    (b"MZ", "application/x-msdownload"),
    (b"\x7fELF", "application/x-elf"),
    (b"%PDF", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"Rar!", "application/vnd.rar"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"\x89PNG", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF8", "image/gif"),
    (b"\xd0\xcf\x11\xe0", "application/x-ole-storage"),
    (b"#!", "text/x-script"),
]
_DEVICE_NAMES = re.compile(r"(con|prn|aux|nul|com\d|lpt\d)(\..*)?", re.IGNORECASE)


def safe_name(raw: str) -> str:
    """A harmless file name made from one that came out of network traffic."""
    # Category C: control characters, text direction marks, broken UTF-8.
    name = "".join(
        "_" if ch in '<>:"/\\|?*' or unicodedata.category(ch)[0] == "C" else ch for ch in raw
    )
    name = name.strip(" .") or "object"
    if _DEVICE_NAMES.fullmatch(name):
        name = "_" + name
    if len(name) > 120:
        stem, dot, ending = name.rpartition(".")
        name = f"{stem[:100]}.{ending}" if dot and len(ending) <= 10 else name[:120]
    return name


def _free_path(folder: Path, name: str) -> Path:
    path = folder / name
    stem, ending = path.stem, path.suffix
    count = 1
    while os.path.lexists(path):
        path = folder / f"{stem}({count}){ending}"
        count += 1
    return path


def _describe(path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"name": path.name}
    try:
        info["size_bytes"] = path.stat().st_size
        with path.open("rb") as stream:
            head = stream.read(16)
            stream.seek(0)
            info["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as error:  # an antivirus program may lock or remove the file
        info["error"] = f"Cannot read the file: {error.strerror}"
        return info
    by_content = next((kind for magic, kind in _MAGIC if head.startswith(magic)), None)
    # What the bytes say counts more than what the name says.
    info["content_type"] = by_content or mimetypes.guess_type(path.name)[0]
    return info


def _folder_size(folder: Path) -> int:
    total = 0
    for name in os.listdir(folder):
        try:
            total += os.stat(folder / name).st_size
        except OSError:
            pass
    return total


async def _run_with_size_limit(args: list[str], folder: Path) -> runner.Result:
    """Run tshark and stop it when the files it writes grow too big.

    Unpacked content can be a thousand times larger than the capture.
    """
    limit = settings().max_export_bytes
    job = asyncio.create_task(runner.run("tshark", args, check=False))
    try:
        while True:
            done, _ = await asyncio.wait({job}, timeout=0.05)
            if await asyncio.to_thread(_folder_size, folder) > limit:
                raise WiresharkError(
                    f"The exported files are larger than {limit // 1024 ** 2} MB in total, so "
                    "nothing was kept. Export less with display_filter, for example one "
                    "'tcp.stream == N', or raise WIRESHARK_MCP_MAX_EXPORT_MB."
                )
            if done:
                return job.result()
    finally:
        job.cancel()
        await asyncio.wait({job})


def _name_key(name: str) -> tuple[str, int]:
    """'b(2).txt' -> ('b.txt', 2). tshark numbers equal names in order of the packets."""
    match = re.fullmatch(r"(.*)\((\d+)\)(\.[^.]*)?", name)
    return (match[1] + (match[3] or ""), int(match[2])) if match else (name, 0)


async def _http_origins(args: list[str], files: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Which HTTP message each exported file came from. ``files``: name -> SHA-256.

    The content is compared, because the names tshark gives can be wrong (pipelined requests).
    Files that could belong to several messages are left out.
    """
    fields = ("frame.number", "http.file_data", "http.request.full_uri", "http.content_type")
    options = ["-T", "fields", "-E", f"aggregator={SEP}"]
    for name in fields:
        options += ["-e", name]
    result = await runner.run("tshark", [*args, *options], check=False)
    lines = result.stdout.splitlines()
    if result.truncated:
        lines = lines[:-1]
    messages: dict[str, list[dict[str, Any]]] = {}
    for line in lines:
        frame, bodies, url, kind = (line.split("\t") + [""] * 3)[:4]
        if not bodies or SEP in bodies:
            continue  # several messages in one packet: unclear which address belongs to which
        origin: dict[str, Any] = {"packet_number": int(frame)}
        if url:
            url = unescape(url)
            origin["url"] = url[:1000]
            if host := re.match(r"\w+://([^/]+)", url):
                origin["host"] = host[1]
        if kind:
            origin["http_content_type"] = unescape(kind)
        messages.setdefault(hashlib.sha256(bytes.fromhex(bodies)).hexdigest(), []).append(origin)

    alike: dict[tuple[str, str], list[str]] = {}  # files with the same content and basic name
    for name in sorted(files, key=_name_key):
        alike.setdefault((files[name], _name_key(name)[0]), []).append(name)
    origins = {}
    for (digest, base), names in alike.items():
        candidates = messages.get(digest, [])
        if len(candidates) > 1:
            wanted = "" if base == "%5c" else unquote(base)
            candidates = [
                c for c in candidates
                if unquote(c.get("url", "?").split("?")[0].rpartition("/")[2]) == wanted
            ]
        if len(candidates) == len(names):
            origins.update(zip(names, candidates))
    return origins


def _page_name(raw: str, origin: dict[str, Any]) -> str:
    """tshark calls the page at '/' '%5c'."""
    if _name_key(raw)[0] != "%5c":
        return raw
    return "index.html" if "html" in origin.get("http_content_type", "") else "index"


# --- hex dumps -----------------------------------------------------------------------------

# A first line such as '0000  45 00', '00000000: 4500' or '0x0000:  4500'.
_OFFSET_LINE = re.compile(
    r"^[ \t]*(0x)?0{3,8}(:|[ \t]{2,}|[ \t](?=[0-9a-f]{2}(\s|$)))", re.IGNORECASE | re.MULTILINE
)


_DUMP_LINE = re.compile(r"[ \t]*(?:0x)?([0-9a-f]{3,8})(?::|[ \t]+|$)", re.IGNORECASE)
_HEX_TOKEN = re.compile(r"([ \t]*)((?:[0-9a-f]{2})+)", re.IGNORECASE)


def _line_bytes(line: str, column: int, count: int | None) -> tuple[bytes, int]:
    """Bytes of one dump line from ``column`` on, and the column where they end.

    With ``count`` exactly so many are read. Without it they end at a wide gap, which is where
    the ASCII column begins. Programs that write each byte apart often put two spaces after 8
    bytes only for the eye; those that write pairs of bytes (xxd, tcpdump) do not.
    """
    data = b""
    end = column
    bytes_apart = True
    while count is None or len(data) < count:
        token = _HEX_TOKEN.match(line, end)
        if token is None:
            break
        if count is None:
            gap = token[1]
            for_the_eye = len(gap) == 2 and bytes_apart and len(data) == 8
            if data and ("\t" in gap or len(gap) > 1) and not for_the_eye:
                break
            if line[token.end():token.end() + 1].strip():
                break  # part of a longer word, so not hex
        value = bytes.fromhex(token[2])
        bytes_apart = bytes_apart and len(value) == 1
        if count is not None:
            value = value[: count - len(data)]
        end = token.start(2) + 2 * len(value)
        data += value
    return data, end


def _dump_packets(text: str) -> list[bytes]:
    """Packets of a hex dump with offsets; an offset of 0 begins a new packet."""
    dumps: list[list[tuple[int, str, int]]] = []
    for line in text.splitlines():
        match = _DUMP_LINE.match(line)
        if not match:
            continue  # headings and empty lines
        entry = (int(match[1], 16), line, match.end())
        if entry[0] == 0:
            dumps.append([entry])
        elif dumps and entry[0] > dumps[-1][-1][0]:
            dumps[-1].append(entry)
    packets = []
    for rows in dumps:
        packet = b""
        hex_end = 0  # where the hex column ends, known from the full lines
        for (offset, line, column), following in zip(rows, rows[1:]):
            count = following[0] - offset
            data, end = _line_bytes(line, column, count)
            if len(data) < count:
                raise WiresharkError(
                    f"The line at offset {offset:x} holds {len(data)} bytes, but the next offset "
                    f"is {following[0]:x}. Lines may be missing ('*' in hexdump output; use -v)."
                )
            packet += data
            hex_end = max(hex_end, end)
        _, line, column = rows[-1]
        packet += _line_bytes(line[: hex_end or None], column, None)[0]
        if packet:
            packets.append(packet)
    return packets


def _plain_packets(text: str) -> list[bytes]:
    """Packets given as bare hex digits, with an empty line between two packets."""
    packets = []
    for block in re.split(r"\n[ \t]*\n", text.strip()):
        digits = re.sub(r"0x|\\x|[\s:,;-]", "", block, flags=re.IGNORECASE)
        if bad := re.search(r"[^0-9a-fA-F]", digits):
            raise WiresharkError(f"{bad.group()!r} is not a hex digit. Give only the packet bytes.")
        if len(digits) % 2:
            raise WiresharkError("A packet has an odd number of hex digits; half a byte is missing.")
        if digits:
            packets.append(bytes.fromhex(digits))
    return packets


def _hex_dump(text: str) -> str:
    """Clean input for text2pcap, which cannot always tell an ASCII column from bytes."""
    text = text.replace("\r\n", "\n")
    packets = _dump_packets(text) if _OFFSET_LINE.search(text) else _plain_packets(text)
    if not packets:
        raise WiresharkError(
            "hex_text holds no bytes. Give plain hex such as 'ff ff ff 45 00', or lines with "
            "offsets such as '0000  ff ff ff 45 00'."
        )
    return "\n\n".join(
        "\n".join(f"{i:06x} {data[i:i + 16].hex(' ')}" for i in range(0, len(data), 16))
        for data in packets
    ) + "\n"


# --- tools ---------------------------------------------------------------------------------


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=WRITES_FILE)
    async def filter_capture(
        file: CaptureFile,
        display_filter: DisplayFilter,
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
        decode_as: DecodeAs = None,
        keylog_file: KeylogFile = None,
        keep_reassembly: Annotated[
            bool,
            Field(description="Also save the packets that carry earlier parts of a matching "
                              "message (TCP segments, IP fragments ...). Without them the message "
                              "cannot be decoded in the new file. false saves exact matches only."),
        ] = True,
    ) -> dict[str, Any]:
        """Save the packets that match a display filter to a new capture file.
        Use it to cut a big capture down to one host, stream or protocol before more analysis.
        To keep TLS traffic decryptable, choose whole connections, e.g. 'tcp.stream == 3'.
        """
        if not display_filter.strip():
            raise WiresharkError("display_filter is empty. To copy a whole file use convert_capture.")
        source = paths.input_file(file)
        args = read_args(source, display_filter, decode_as=decode_as, keylog_file=keylog_file)
        target = _target(source, output_path, "filtered", ".pcapng", overwrite)

        async def exact_matches() -> dict[str, Any]:
            answer, _ = await _write(
                "tshark", lambda out: [*args, "-F", _file_format(target), "-w", str(out)], target
            )
            return {**answer, "matched_packets": answer["packets"], "added_for_reassembly": 0}

        if not keep_reassembly:
            return await exact_matches()
        matched, result = await _reassembled_from(args)
        wanted = set(matched).union(*matched.values())
        if len(wanted) > len(matched):
            # An added packet may itself have come in parts, e.g. a TCP segment in IP fragments.
            anywhere = " || ".join(_REASSEMBLY_FIELDS)
            parts, _ = await _reassembled_from(
                read_args(source, anywhere, decode_as=decode_as, keylog_file=keylog_file)
            )
            waiting = wanted - set(matched)
            while waiting:
                more = set().union(*(parts.get(frame, ()) for frame in waiting))
                waiting = more - wanted
                wanted |= waiting
        ranges = _ranges(sorted(wanted))
        too_many = result.truncated or len(ranges) > MAX_RANGES * MAX_BATCHES
        if too_many or not wanted:
            answer = await exact_matches()
            if result.truncated or len(wanted) > len(matched):
                answer["note"] = (
                    "Too many packets match to add the earlier parts of split messages; only exact "
                    "matches were saved. Use a narrower filter to keep split messages whole."
                )
            return answer
        answer = await _save_ranges(source, ranges, target)
        answer["matched_packets"] = len(matched)
        answer["added_for_reassembly"] = len(wanted) - len(matched)
        if "cut short" in result.stderr:
            answer["note"] = _CUT_SHORT_NOTE
        return answer

    @mcp.tool(annotations=WRITES_FILE)
    async def slice_capture(
        file: CaptureFile,
        first_packet: Annotated[int | None, Field(ge=1, description="First packet number.")] = None,
        last_packet: Annotated[
            int | None, Field(ge=1, description="Last packet number, included.")
        ] = None,
        start_time: Annotated[
            str | None,
            Field(description="Keep packets from this time on. Numbers below 100000000, or with a "
                              "plus sign, are seconds from the first packet ('12.5', '+5'); larger "
                              "ones are seconds since 1970. ISO 8601 works too."),
        ] = None,
        end_time: Annotated[
            str | None, Field(description="Keep packets before this time; same forms as start_time.")
        ] = None,
        snaplen: Annotated[
            int | None,
            Field(ge=1, le=262144, description="Cut every packet to this many bytes."),
        ] = None,
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Save a range of packets, by packet number or by time, to a new capture file.
        Much faster than a display filter on big files. Packet numbers start at 1 in the new file.
        """
        by_number = first_packet is not None or last_packet is not None
        by_time = start_time is not None or end_time is not None
        if by_number and by_time:
            raise WiresharkError("Give either packet numbers or times, not both.")
        if not by_number and not by_time and snaplen is None:
            raise WiresharkError("Give first_packet/last_packet, start_time/end_time or snaplen.")
        first = first_packet or 1
        if last_packet is not None and last_packet < first:
            raise WiresharkError("last_packet is smaller than first_packet.")
        source = paths.input_file(file)
        options = []
        if start_time is not None:
            options += ["-A", await _time(start_time, source)]
        if end_time is not None:
            options += ["-B", await _time(end_time, source)]
        if snaplen is not None:
            options += ["-s", str(snaplen)]
        # For editcap a range that ends with 0 goes to the end of the file.
        chosen = [f"{first}-{last_packet or 0}"] if by_number else []
        if chosen:
            options.append("-r")
        target = _target(source, output_path, "slice", ".pcapng", overwrite)
        answer, _ = await _write(
            "editcap",
            lambda out: [*options, "-F", _file_format(target), str(source), str(out), *chosen],
            target,
        )
        if not answer["packets"]:
            answer["note"] = f"No packet lies in this range. {await _extent(source)}"
        return answer

    @mcp.tool(annotations=WRITES_FILE)
    async def merge_captures(
        files: Annotated[
            list[str], Field(min_length=2, max_length=100, description="Capture files to join.")
        ],
        output_path: OutputPath = None,
        append: Annotated[
            bool,
            Field(description="Put the files one after another instead of sorting by time."),
        ] = False,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Join several capture files into one, in order of packet time.
        Use it when one event was recorded in several places or in ring buffer parts.
        """
        sources = [paths.input_file(f) for f in files]
        target = paths.output_file(output_path, "merged", ".pcapng", overwrite)
        for source in sources:
            paths.not_same_file(source, target)
        options = ["-a"] if append else []
        answer, _ = await _write(
            "mergecap",
            lambda out: [
                *options, "-F", _file_format(target), "-w", str(out), *map(str, sources)
            ],
            target,
            sort=not append,  # mergecap relies on inputs that are in order themselves
        )
        return {**answer, "merged_files": len(sources)}

    @mcp.tool(annotations=WRITES_FILE)
    async def split_capture(
        file: CaptureFile,
        packets_per_file: Annotated[
            int | None, Field(ge=1, description="At most this many packets in each part.")
        ] = None,
        seconds_per_file: Annotated[
            float | None,
            Field(gt=0, allow_inf_nan=False, description="Length of time that each part covers."),
        ] = None,
        output_folder: Annotated[
            str | None, Field(description="Folder for the parts. Leave empty for a new folder.")
        ] = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Split a capture into several smaller files, by packet count or by time.
        Give exactly one of packets_per_file and seconds_per_file.
        """
        if (packets_per_file is None) == (seconds_per_file is None):
            raise WiresharkError("Give exactly one of packets_per_file and seconds_per_file.")
        source = paths.input_file(file)
        [facts] = await capture_facts([source])
        if not facts["packets"]:
            raise WiresharkError("The capture holds no packets.")
        if packets_per_file:
            expected = math.ceil(facts["packets"] / packets_per_file)
            options = ["-c", str(packets_per_file)]
        else:
            expected = int(facts["duration_seconds"] / seconds_per_file) + 1
            options = ["-i", f"{seconds_per_file:.9f}"]
        if expected > MAX_SPLIT_FILES:
            raise WiresharkError(
                f"This would make about {expected} files (limit {MAX_SPLIT_FILES}). Use larger parts."
            )
        folder = paths.output_dir(output_folder, f"{source.stem}-parts")
        temp = folder / f".split-{uuid.uuid4().hex[:8]}"
        temp.mkdir()
        try:
            name = re.sub(r"[^\w.-]+", "_", source.name.split(".")[0])[:60] or "part"
            result = await runner.run(
                "editcap",
                [*options, "-F", "pcapng", str(source), str(temp / f"{name}.pcapng")],
                check=False,
            )
            made = sorted(temp.iterdir())
            if not made or (result.returncode and "cut short" not in result.stderr):
                raise WiresharkError(result.stderr[:4000] or "editcap could not split the file.")
            targets = [folder / part.name for part in made]
            taken = [t.name for t in targets if t.exists()]
            if taken and not overwrite:
                raise WiresharkError(
                    f"{folder} already holds {taken[0]}. Pass overwrite=true or another folder."
                )
            for target in targets:
                paths.not_same_file(source, target)
            for part, target in zip(made, targets):
                os.replace(part, target)
        except OSError as error:
            raise WiresharkError(f"Cannot write to {folder}: {error.strerror}.") from None
        finally:
            await _discard(temp)
        listed = targets[:MAX_LISTED]
        answer: dict[str, Any] = {
            "output_folder": str(folder),
            "file_count": len(targets),
            "files": [
                {"output": str(t), **f} for t, f in zip(listed, await capture_facts(listed))
            ],
        }
        if len(targets) > len(listed):
            answer["note"] = (
                f"Only the first {len(listed)} files are listed; all are in output_folder and are "
                "numbered in the same way."
            )
        return answer

    @mcp.tool(annotations=WRITES_FILE)
    async def remove_duplicates(
        file: CaptureFile,
        window: Annotated[
            int,
            Field(ge=1, le=999_999, description="Compare each packet with this many before it."),
        ] = 5,
        window_seconds: Annotated[
            float | None,
            Field(gt=0, allow_inf_nan=False,
                  description="Compare with the packets of the last seconds instead of a count."),
        ] = None,
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Remove packets that are byte-for-byte repeats of a recent packet.
        Use it when a mirror port or two interfaces recorded the same packet twice.
        Retransmissions usually differ in some header bytes and stay.
        """
        source = paths.input_file(file)
        target = _target(source, output_path, "dedup", ".pcapng", overwrite)
        # editcap counts the packet itself as part of the window.
        options = (
            ["-w", f"{window_seconds:.9f}"] if window_seconds else ["-D", str(window + 1)]
        )
        answer, messages = await _write(
            "editcap",
            lambda out: [*options, "-F", _file_format(target), str(source), str(out)],
            target,
        )
        counts = re.search(r"(\d+) packets? seen, (\d+) packets? skipped", messages)
        if counts:
            answer["packets_before"] = int(counts[1])
            answer["removed"] = int(counts[2])
        return answer

    @mcp.tool(annotations=WRITES_FILE)
    async def convert_capture(
        file: CaptureFile,
        format: Annotated[
            Literal["pcapng", "pcap", "nsecpcap", "snoop", "netmon2", "ngsniffer", "lanalyzer",
                    "k12text"],
            Field(description="Target format. nsecpcap is pcap with nanosecond times."),
        ],
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Convert a capture to another file format, for example pcapng to pcap for older programs.
        An output name that ends in .gz is compressed. Formats other than pcapng lose comments,
        interface names and embedded TLS keys. k12text and lanalyzer also change the absolute
        packet times; only the time between packets stays right.
        """
        source = paths.input_file(file)
        target = _target(source, output_path, format, _FORMAT_SUFFIX[format], overwrite)
        answer, _ = await _write(
            "editcap", lambda out: ["-F", format, str(source), str(out)], target
        )
        if format in _TIME_CHANGING_FORMATS:
            changed = (
                f"The absolute packet times are wrong in the new file: "
                f"{_TIME_CHANGING_FORMATS[format]}. The time between packets is kept."
            )
            answer["note"] = " ".join(filter(None, [answer.get("note"), changed]))
        return {**answer, "format": format}

    @mcp.tool(annotations=WRITES_FILE)
    async def shift_time(
        file: CaptureFile,
        seconds: Annotated[
            float,
            Field(ge=-1e10, le=1e10, allow_inf_nan=False,
                  description="Seconds to add to every packet time; negative moves back."),
        ],
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Move the time of all packets by a fixed number of seconds.
        Use it to correct a wrong clock before merging captures from two machines.
        """
        source = paths.input_file(file)
        target = _target(source, output_path, "shifted", ".pcapng", overwrite)
        answer, _ = await _write(
            "editcap",
            lambda out: [
                "-t", f"{seconds:.9f}", "-F", _file_format(target), str(source), str(out)
            ],
            target,
        )
        return {**answer, "shifted_seconds": seconds}

    @mcp.tool(annotations=WRITES_FILE)
    async def add_packet_comment(
        file: CaptureFile,
        packet_number: Annotated[int, Field(ge=1, description="Number of the packet.")],
        comment: Annotated[str, Field(min_length=1, max_length=8000, description="Comment text.")],
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Attach a comment to one packet in a new pcapng file; earlier comments stay.
        Wireshark shows it with the packet, and the filter 'frame.comment' finds it.
        """
        source = paths.input_file(file)
        target = _target(source, output_path, "commented", ".pcapng", overwrite)
        _need_pcapng(target, "comments")
        [facts] = await capture_facts([source])
        if packet_number > facts["packets"]:
            raise WiresharkError(
                f"There is no packet {packet_number}; the file has {facts['packets']} packets."
            )
        answer, _ = await _write(
            "editcap",
            lambda out: [
                "--preserve-packet-comments", "-a", f"{packet_number}:{comment}",
                "-F", "pcapng", str(source), str(out),
            ],
            target,
        )
        return {**answer, "packet_number": packet_number}

    @mcp.tool(annotations=WRITES_FILE)
    async def export_objects(
        file: CaptureFile,
        protocol: Annotated[
            Literal["http", "smb", "tftp", "imf", "ftp-data", "dicom"],
            Field(description="Protocol that carried the files; imf means e-mail messages."),
        ] = "http",
        output_folder: Annotated[
            str | None,
            Field(description="Empty or new folder for the files. Leave out for a new one."),
        ] = None,
        display_filter: DisplayFilter = "",
        keylog_file: KeylogFile = None,
        limit: Annotated[int, Field(ge=1, le=500, description="How many files to list.")] = 50,
    ) -> dict[str, Any]:
        """Extract the files that were transferred over HTTP, SMB, TFTP, FTP, e-mail or DICOM.
        Gives name, size, SHA-256 and content type of each, for HTTP also the address and packet
        when they are certain. The files come from the network and may
        be harmful: they are only saved, so never run or open them without care.
        """
        source = paths.input_file(file)
        args = read_args(source, keylog_file=keylog_file)
        if display_filter.strip():
            args += ["-2", "-R", display_filter.strip()]  # -Y has no effect on exported objects
        # Files from the network must never land among other files, so the folder has to be empty.
        folder = paths.output_dir(output_folder, f"{source.stem}-{protocol}", empty=True)
        temp = folder / f".{uuid.uuid4().hex[:6]}"  # short: tshark cannot write very long paths
        temp.mkdir()
        try:
            # tshark splits this value at the first comma only, so the folder may contain commas.
            result = await _run_with_size_limit(
                [*args, "-Q", "--export-objects", f"{protocol},{temp}"], temp
            )
            if result.returncode and "cut short" not in result.stderr:
                raise WiresharkError(result.stderr[:4000] or "tshark could not export the files.")
            raw_files = {}
            for entry in os.scandir(temp):
                if entry.is_file(follow_symlinks=False):
                    raw_files[entry.name] = await asyncio.to_thread(_describe, Path(entry.path))
            origins = {}
            if protocol == "http" and raw_files:
                chosen = f"({display_filter}) && " if display_filter.strip() else ""
                origins = await _http_origins(
                    read_args(source, f"{chosen}http.file_data", keylog_file=keylog_file),
                    {name: info["sha256"] for name, info in raw_files.items() if "sha256" in info},
                )
            objects = []
            for raw in sorted(raw_files, key=_name_key):
                origin = origins.get(raw, {})
                target = _free_path(folder, safe_name(_page_name(raw, origin)))
                try:
                    os.replace(temp / raw, target)
                except OSError:  # an antivirus program took it
                    continue
                objects.append({**raw_files[raw], "name": target.name, **origin})
        finally:
            await _discard(temp)
        answer: dict[str, Any] = {
            "output_folder": str(folder),
            "file_count": len(objects),
            "objects": objects[:limit],
        }
        notes = []
        if not objects:
            notes.append(f"No {protocol} files were found in the capture.")
        if len(objects) > limit:
            notes.append(f"Only the first {limit} files are listed; all are in output_folder.")
        if failed := result.stderr.count("The path to the file"):
            notes.append(f"{failed} files could not be saved because their names are too long.")
        if notes:
            answer["note"] = " ".join(notes)
        return answer

    @mcp.tool(annotations=WRITES_FILE)
    async def import_hex(
        hex_text: Annotated[
            str,
            Field(min_length=2, max_length=5_000_000,
                  description="Plain hex bytes with an empty line between packets, or a hex dump "
                              "with offsets (Wireshark, xxd, tcpdump -x)."),
        ],
        output_path: OutputPath = None,
        encapsulation: Annotated[
            Literal["ethernet", "raw-ip", "raw-ipv4", "raw-ipv6", "wifi", "wifi-radiotap",
                    "linux-sll", "ppp", "null-loopback", "bluetooth-hci", "usb-linux"],
            Field(description="What the first byte of each packet belongs to."),
        ] = "ethernet",
        wrap_in: Annotated[
            Literal["none", "udp", "tcp"],
            Field(description="Put invented Ethernet, IP and UDP/TCP headers before the bytes, "
                              "for data that is only an application message."),
        ] = "none",
        source_port: Annotated[
            int, Field(ge=1, le=65535, description="Port for the invented source side (udp and tcp).")
        ] = 50000,
        destination_port: Annotated[
            int, Field(ge=1, le=65535, description="Port for the invented destination side (udp and tcp).")
        ] = 50001,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Make a capture file from packet bytes written as hex text.
        Use it to let Wireshark decode bytes from a log, a document or a debugger.
        """
        if wrap_in != "none" and encapsulation != "ethernet":
            raise WiresharkError("wrap_in works only with encapsulation 'ethernet'.")
        dump = _hex_dump(hex_text)
        options = ["-E", _ENCAPSULATIONS[encapsulation]]
        if wrap_in != "none":
            options += ["-u" if wrap_in == "udp" else "-T", f"{source_port},{destination_port}"]
        target = paths.output_file(output_path, "imported", ".pcapng", overwrite)
        options += ["-F", _file_format(target)]
        answer, _ = await _write(
            "text2pcap", lambda out: [*options, "-", str(out)], target, stdin=dump.encode()
        )
        return answer

    @mcp.tool(annotations=WRITES_FILE)
    async def embed_tls_keys(
        file: CaptureFile,
        keylog_file: Annotated[
            str, Field(description="TLS key log file (SSLKEYLOGFILE format) for this capture.")
        ],
        output_path: OutputPath = None,
        overwrite: Overwrite = False,
    ) -> dict[str, Any]:
        """Store TLS keys inside a new pcapng file, so that Wireshark decrypts it without extra files.
        Anyone who gets the new file can read the decrypted traffic.
        """
        source, keys = paths.input_file(file), paths.input_file(keylog_file)
        with keys.open(encoding="utf-8", errors="replace") as lines:
            count = sum(1 for line in lines if _KEYLOG_LINE.fullmatch(line.strip()))
        if not count:
            raise WiresharkError(
                f"{keys} has no TLS keys. Expected lines such as 'CLIENT_RANDOM <hex> <hex>'."
            )
        target = _target(source, output_path, "with-keys", ".pcapng", overwrite)
        _need_pcapng(target, "TLS keys")
        answer, _ = await _write(
            "editcap",
            lambda out: ["--inject-secrets", f"tls,{keys}", "-F", "pcapng", str(source), str(out)],
            target,
        )
        return {**answer, "embedded_keys": count}
