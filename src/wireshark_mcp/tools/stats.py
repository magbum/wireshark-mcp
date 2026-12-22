"""Statistics over a whole capture: protocols, talkers, load over time, delays, warnings."""

from __future__ import annotations

import asyncio
import math
import re
import statistics
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from pydantic import Field

from .. import runner
from ..common import (
    READ_ONLY,
    SEP,
    CaptureFile,
    DecodeAs,
    DisplayFilter,
    KeylogFile,
    Offset,
    clip,
    field_rows,
    read_args,
    stat_filter,
    unescape,
)
from ..errors import WiresharkError
from ..paths import input_file

AddressType = Literal[
    "tcp", "udp", "ip", "ipv4", "ipv6", "eth", "sctp", "dccp", "mptcp", "wlan", "usb", "bluetooth",
    "wpan", "zbee_nwk", "fc", "fddi", "tr", "sll", "ipx", "ncp", "rsvp", "ltp", "bpv7", "ilnp",
    "jxta", "opensafety", "dnp3",
]  # fmt: skip
WITH_PORTS = ("tcp", "udp", "sctp", "dccp", "mptcp")
Limit = Annotated[int, Field(ge=1, le=300, description="Most rows to return.")]

PARTIAL_NOTE = (
    "The capture gave more data than the output limit, so only its first part was counted. "
    "Narrow the display filter, cut the file with slice_capture, or raise WIRESHARK_MCP_MAX_OUTPUT_MB."
)


# ---------------------------------------------------------------- helpers


def both(first: str, second: str) -> str:
    """Two display filters joined with "and"; either may be empty."""
    parts = [p.strip() for p in (first, second) if p.strip()]
    return " && ".join(f"({p})" for p in parts) if len(parts) > 1 else "".join(parts)


def decimal(text: str) -> float:
    """A float from tshark, which follows the decimal comma of the system locale."""
    return float(text.replace(",", "."))


async def tshark(path: Path, args: Sequence[str], keylog_file: str | None = None) -> runner.Result:
    files = [path, input_file(keylog_file)] if keylog_file else [path]
    return await runner.run("tshark", args, cache_files=files)


def paged(name: str, rows: Sequence[Any], offset: int, limit: int) -> dict[str, Any]:
    """One page of a list, with the facts needed to ask for the next one."""
    result = {name: rows[offset : offset + limit], "offset": offset, "has_more": len(rows) > offset + limit}
    if result["has_more"]:
        result["next_offset"] = offset + limit
    return result


async def all_rows(
    path: Path,
    fields: Sequence[str],
    display_filter: str = "",
    *,
    occurrence: Literal["a", "f", "l"] = "f",
    options: Sequence[str] = (),
    decode_as: Sequence[str] | None = None,
    keylog_file: str | None = None,
) -> tuple[list[list[str]], bool]:
    """Fields of every matching packet, plus "the output limit cut the list".

    With occurrence "a" the values of a repeated field are joined with SEP."""
    args = read_args(path, display_filter, decode_as=decode_as, keylog_file=keylog_file)
    args += [*options, "-T", "fields", "-E", "separator=/t"]
    args += ["-E", f"occurrence={occurrence}", "-E", f"aggregator={SEP}"]
    for name in fields:
        args += ["-e", name]
    result = await tshark(path, args, keylog_file)
    lines = result.stdout.split("\n")
    # The last piece is empty, or half a line when the output was cut.
    return [[unescape(v) for v in line.split("\t")] for line in lines[:-1]], result.truncated


_UNITS = {"bytes": 1, "byte": 1, "kB": 10**3, "MB": 10**6, "GB": 10**9, "TB": 10**12}
_SIZE = r"\s+([\d.,']+)(?:\s+(bytes?|[kMGT]B))?"
_PAIR = r"\s+(\d+)" + _SIZE
_CONVERSATION = re.compile(rf"^(.+?)\s+<->\s+(.+?){_PAIR * 3}\s+(-?[\d.,]+)\s+(-?[\d.,]+)\s*$")
_ENDPOINT = re.compile(rf"^(\S.*?){_PAIR * 3}(?:\s|$)")
_ENDPOINT_PORT = re.compile(rf"^(\S.*?)\s+(\d+){_PAIR * 3}(?:\s|$)")


def _size(value: str, unit: str | None) -> int:
    return int(re.sub(r"[.,']", "", value)) * _UNITS[unit or "bytes"]


def _split_port(address: str) -> tuple[str, int | None]:
    host, _, port = address.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else (address, None)


def parse_conversations(text: str, with_ports: bool) -> list[dict[str, Any]]:
    rows = []
    for line in text.splitlines():
        m = _CONVERSATION.match(line)
        if not m:
            continue
        row: dict[str, Any] = {}
        for side, address in (("a", m[1]), ("b", m[2])):
            row[f"address_{side}"] = address
            if with_ports:
                row[f"address_{side}"], row[f"port_{side}"] = _split_port(address)
        # tshark prints the direction b -> a first.
        row |= {
            "packets": int(m[9]),
            "bytes": _size(m[10], m[11]),
            "packets_a_to_b": int(m[6]),
            "bytes_a_to_b": _size(m[7], m[8]),
            "packets_b_to_a": int(m[3]),
            "bytes_b_to_a": _size(m[4], m[5]),
            "start": decimal(m[12]),
            "duration": decimal(m[13]),
        }
        rows.append(row)
    return rows


def unread_conversations(text: str, rows: Sequence[Any]) -> int:
    """How many lines of the table parse_conversations could not read."""
    lines = [ln for ln in text.splitlines() if " <-> " in ln and not ln.startswith("Filter:")]
    return len(lines) - len(rows)


def parse_endpoints(text: str, with_ports: bool) -> list[dict[str, Any]]:
    rows = []
    for line in text.splitlines():
        m = (_ENDPOINT_PORT if with_ports else _ENDPOINT).match(line)
        if not m:
            continue
        address, *rest = m.groups()
        row: dict[str, Any] = {"address": address}
        if with_ports:
            row["port"] = int(rest.pop(0))
        row |= {
            "packets": int(rest[0]),
            "bytes": _size(rest[1], rest[2]),
            "packets_sent": int(rest[3]),
            "bytes_sent": _size(rest[4], rest[5]),
            "packets_received": int(rest[6]),
            "bytes_received": _size(rest[7], rest[8]),
        }
        rows.append(row)
    return rows


async def _address_table(file: str, table: str, display_filter: str) -> str:
    path = input_file(file)
    table = table.replace(",ipv4", ",ip")  # tshark's name for IPv4
    stat = ["-q", "-z", f"{table}{stat_filter(display_filter)}"]
    try:
        # Exact byte counts instead of "2548 kB".
        exact = ["-o", "conv.machine_readable:TRUE"]
        return (await tshark(path, [*read_args(path), *exact, *stat])).stdout
    except WiresharkError as error:
        if "machine_readable" not in str(error):
            raise
        return (await tshark(path, [*read_args(path), *stat])).stdout  # Wireshark before 4.2


def parse_hierarchy(text: str) -> list[dict[str, Any]]:
    """The indented table of ``io,phs`` as a tree."""
    roots: list[dict[str, Any]] = []
    open_nodes: list[tuple[int, dict[str, Any]]] = []
    for line in text.splitlines():
        m = re.match(r"^(\s*)(\S+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if not m:
            continue
        depth = len(m[1])
        node = {"protocol": m[2], "packets": int(m[3]), "bytes": int(m[4])}
        while open_nodes and open_nodes[-1][0] >= depth:
            open_nodes.pop()
        if open_nodes:
            open_nodes[-1][1].setdefault("children", []).append(node)
        else:
            roots.append(node)
        open_nodes.append((depth, node))
    return roots


def nice_interval(duration: float, wanted: int = 30) -> float:
    """1, 2 or 5 times a power of ten, giving about ``wanted`` intervals or fewer."""
    if duration <= 0:
        return 1.0
    raw = duration / wanted
    power = 10.0 ** math.floor(math.log10(raw))
    step = next(s for s in (1, 2, 5, 10) if s * power >= raw * 0.999)
    return max(0.001, float(f"{step * power:.6g}"))


def percentile(ordered: Sequence[float], percent: float) -> float:
    return ordered[max(0, math.ceil(len(ordered) * percent / 100) - 1)]


# ---------------------------------------------------------------- expert info

SEVERITIES = {"comment": 0x100000, "chat": 0x200000, "note": 0x400000,
              "warning": 0x600000, "error": 0x800000}  # fmt: skip
_SEVERITY_NAMES = {value: name for name, value in SEVERITIES.items()}
_GROUPS = dict(enumerate(
    ("checksum", "sequence", "response", "request", "undecoded", "reassemble", "malformed", "debug",
     "protocol", "security", "comment", "decryption", "assumption", "deprecated", "receive",
     "interface", "dissector bug"), start=1))  # fmt: skip


# ---------------------------------------------------------------- response times

# protocol: (field with the time, unit in milliseconds, field that says what was asked)
RESPONSE_FIELDS = {
    "http": ("http.time", 1000, "http.request.full_uri"),
    "http2": ("http2.time", 1000, "http2.headers.status"),
    "dns": ("dns.time", 1000, "dns.qry.name"),
    "tcp": ("tcp.analysis.ack_rtt", 1000, "tcp.stream"),
    "icmp": ("icmp.resptime", 1, "icmp.seq"),
    "icmpv6": ("icmpv6.resptime", 1, "icmpv6.echo.sequence_number"),
    "smb": ("smb.time", 1000, "smb.cmd"),
    "smb2": ("smb2.time", 1000, "smb2.cmd"),
    "ldap": ("ldap.time", 1000, "ldap.messageID"),
    "kerberos": ("kerberos.time", 1000, "kerberos.msg_type"),
    "radius": ("radius.time", 1000, "radius.code"),
    "diameter": ("diameter.resp_time", 1000, "diameter.cmd.code"),
    "dcerpc": ("dcerpc.time", 1000, "dcerpc.opnum"),
    "rpc": ("rpc.time", 1000, "rpc.program"),
    "snmp": ("snmp.time", 1000, "snmp.request_id"),
    "sip": ("sip.response-time", 1, "sip.Status-Code"),
    "imap": ("imap.time", 1000, "imap.response.command"),
    "coap": ("coap.response_time", 1000, "coap.code"),
    "modbus": ("modbus.response_time", 1000, "modbus.func_code"),
    "gtpv2": ("gtpv2.response_time", 1000, "gtpv2.message_type"),
}
ResponseProtocol = Literal[
    "http", "http2", "dns", "tcp", "icmp", "icmpv6", "smb", "smb2", "ldap", "kerberos", "radius",
    "diameter", "dcerpc", "rpc", "snmp", "sip", "imap", "coap", "modbus", "gtpv2",
]  # fmt: skip


# ---------------------------------------------------------------- any -z statistic

# These need values the tool does not take, or have a better tool of their own.
_NOT_OFFERED = {"proto,colinfo", "dcerpc,srt", "rpc,srt", "scsi,srt"}
# tshark accepts any filter text after these and then ignores it, or takes it for something else.
_WITHOUT_FILTER = {"credentials", "diameter,avp", "gsm_a", "hosts", "rpc,programs", "rtp,streams",
                   "sctp,stat", "sv"}  # fmt: skip
_known_statistics: frozenset[str] = frozenset()


async def known_statistics() -> frozenset[str]:
    global _known_statistics
    if not _known_statistics:
        result = await runner.run("tshark", ["-z", "help"], check=False)
        names = re.findall(r"^\s+([\w-]+(?:,[\w-]+)*)\s*$", f"{result.stdout}\n{result.stderr}", re.M)
        # clean_stderr strips the indentation, so take bare names from there as well.
        names += re.findall(r"^([\w-]+(?:,[\w-]+)*)$", result.stderr, re.M)
        _known_statistics = frozenset(
            n for n in names if n not in _NOT_OFFERED and not n.startswith("follow,")
        )
        if not _known_statistics:
            raise WiresharkError("tshark did not list its statistics.")
    return _known_statistics


# ---------------------------------------------------------------- tools


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def protocol_hierarchy(
        file: CaptureFile,
        display_filter: DisplayFilter = "",
        keylog_file: KeylogFile = None,
        decode_as: DecodeAs = None,
    ) -> dict[str, Any]:
        """Which protocols a capture holds, as a tree with packets and bytes per protocol.
        A good first look at an unknown file. Bytes count whole packets, so a parent includes its children."""
        path = input_file(file)
        args = read_args(path, decode_as=decode_as, keylog_file=keylog_file)
        args += ["-q", "-z", f"io,phs{stat_filter(display_filter)}"]
        tree = parse_hierarchy((await tshark(path, args, keylog_file)).stdout)
        return {
            "packets": sum(n["packets"] for n in tree),
            "bytes": sum(n["bytes"] for n in tree),
            "protocols": tree,
        }

    @mcp.tool(annotations=READ_ONLY)
    async def conversations(
        file: CaptureFile,
        protocol: Annotated[AddressType, Field(description="Address layer of the two ends.")] = "tcp",
        display_filter: DisplayFilter = "",
        sort_by: Annotated[
            Literal["bytes", "packets", "duration", "start"],
            Field(description="Largest first by this value; 'start' puts the earliest first."),
        ] = "bytes",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """Who talks to whom: address pairs with packets and bytes each way, start and duration.
        Start is in seconds from the first packet. Use protocol "ip" for hosts and "tcp" or "udp" for single
        connections; list_streams gives the stream numbers that follow_stream needs."""
        text = await _address_table(file, f"conv,{protocol}", display_filter)
        rows = parse_conversations(text, protocol in WITH_PORTS)
        unread = unread_conversations(text, rows)
        rows.sort(key=lambda r: r[sort_by], reverse=sort_by != "start")
        result: dict[str, Any] = {
            "protocol": protocol,
            "total": len(rows),
            **paged("conversations", rows, offset, limit),
        }
        if unread:
            result["note"] = (
                f"{unread} more conversations are missing here because their lines could not be read. "
                "run_statistic with a conv,... statistic shows them as text."
            )
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def endpoints(
        file: CaptureFile,
        protocol: Annotated[AddressType, Field(description="Address layer to list.")] = "ip",
        display_filter: DisplayFilter = "",
        sort_by: Annotated[
            Literal["bytes", "packets", "bytes_sent", "bytes_received"],
            Field(description="Largest first by this value."),
        ] = "bytes",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """Every address in a capture with packets and bytes sent and received.
        Use it to find the busiest hosts (protocol "ip" or "ipv6"), ports ("tcp", "udp") or devices ("eth")."""
        text = await _address_table(file, f"endpoints,{protocol}", display_filter)
        rows = parse_endpoints(text, protocol in WITH_PORTS)
        rows.sort(key=lambda r: r[sort_by], reverse=True)
        return {
            "protocol": protocol,
            "total": len(rows),
            **paged("endpoints", rows, offset, limit),
        }

    @mcp.tool(annotations=READ_ONLY)
    async def traffic_over_time(
        file: CaptureFile,
        interval: Annotated[
            float | None,
            Field(ge=0.001, le=86400 * 30, description="Seconds per interval. Empty: chosen to give about 30."),
        ] = None,
        display_filter: DisplayFilter = "",
        filters: Annotated[
            dict[str, str] | None,
            Field(
                max_length=8,
                description="Extra display filters to count side by side, by name, "
                "e.g. {'dns': 'dns', 'errors': 'tcp.analysis.flags'}.",
            ),
        ] = None,
        offset: Offset = 0,
        limit: Annotated[int, Field(ge=1, le=1000, description="Most intervals to return.")] = 100,
    ) -> dict[str, Any]:
        """Packets and bytes per time interval, with the busiest interval named.
        Use it to find bursts, gaps and when something started. Times are seconds from the first packet of the file."""
        path = input_file(file)
        named = filters or {}
        limit = min(limit, 1600 // (1 + len(named)))  # keeps the answer below about 100,000 characters
        for name, expression in named.items():
            if not expression.strip():
                raise WiresharkError(f"The filter named {name!r} is empty.")
        fields = ["frame.time_relative", "frame.len"]
        series = await asyncio.gather(
            all_rows(path, fields, display_filter),
            *(all_rows(path, fields, both(display_filter, f)) for f in named.values()),
        )
        packets = [(decimal(t), int(size)) for t, size in series[0][0]]
        if not packets:
            return {"packets": 0, "bytes": 0, "intervals": [], "offset": offset, "has_more": False}

        first, last = min(p[0] for p in packets), max(p[0] for p in packets)
        step = interval or nice_interval(last - first)

        def count(rows: Sequence[tuple[float, int]]) -> tuple[Counter[int], Counter[int]]:
            numbers: Counter[int] = Counter()
            sizes: Counter[int] = Counter()
            for time, size in rows:
                slot = math.floor(time / step + 1e-9)
                numbers[slot] += 1
                sizes[slot] += size
            return numbers, sizes

        numbers, sizes = count(packets)
        extra = {
            name: count([(decimal(t), int(size)) for t, size in rows])
            for name, (rows, _) in zip(named, series[1:])
        }

        def describe(slot: int) -> dict[str, Any]:
            row: dict[str, Any] = {
                "start": round(slot * step, 6), "packets": numbers[slot], "bytes": sizes[slot],
            }  # fmt: skip
            if extra:
                row["filters"] = {
                    name: {"packets": n[slot], "bytes": s[slot]} for name, (n, s) in extra.items()
                }
            return row

        low, high = min(numbers), max(numbers)
        begin = low + offset
        end = min(high + 1, begin + limit)
        result: dict[str, Any] = {
            "interval": step,
            "packets": len(packets),
            "bytes": sum(sizes.values()),
            "first_packet": first,
            "last_packet": last,
            "busiest": describe(max(sizes, key=lambda s: (sizes[s], -s))),
            "total_intervals": high - low + 1,
            "intervals": [describe(slot) for slot in range(begin, end)],
            "offset": offset,
            "has_more": end <= high,
        }
        if result["has_more"]:
            result["next_offset"] = offset + limit
        if any(cut for _, cut in series):
            result["note"] = PARTIAL_NOTE
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def expert_info(
        file: CaptureFile,
        min_severity: Annotated[
            Literal["comment", "chat", "note", "warning", "error"],
            Field(description="Leave out anything milder. 'chat' adds normal events such as connection setup."),
        ] = "note",
        display_filter: DisplayFilter = "",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """Wireshark's own findings (errors, warnings, notes), grouped by message with counts and example packets.
        Use it to spot malformed packets, retransmissions, resets and protocol errors quickly.
        Notes that tshark does not store in packet fields are left out; run_statistic("expert") shows those too."""
        path = input_file(file)
        minimum = SEVERITIES[min_severity]
        fields = ["severity", "group", "message"]
        rows, cut = await all_rows(
            path,
            ["frame.number", *(f"_ws.expert.{f}" for f in fields)],
            both(display_filter, f"_ws.expert.severity >= {minimum}"),
            occurrence="a",
        )
        found: dict[tuple[int, int, str], dict[str, Any]] = {}
        totals: Counter[str] = Counter()
        for frame, severities, groups, messages in rows:
            for level, group, message in zip(*(v.split(SEP) for v in (severities, groups, messages))):
                if int(level) < minimum:
                    continue
                severity = _SEVERITY_NAMES.get(int(level), level)
                totals[severity] += 1
                item = found.setdefault(
                    (int(level), int(group), message),
                    {
                        "severity": severity,
                        "group": _GROUPS.get(int(group) >> 24, group),
                        "message": message,
                        "count": 0,
                        "example_packets": [],
                    },
                )
                item["count"] += 1
                if len(item["example_packets"]) < 5:
                    item["example_packets"].append(int(frame))
        ordered = sorted(found.items(), key=lambda kv: (-kv[0][0], -kv[1]["count"]))
        result: dict[str, Any] = {
            "counts": dict(totals),
            "total_messages": len(ordered),
            **paged("messages", [item for _, item in ordered], offset, limit),
        }
        if cut:
            result["note"] = PARTIAL_NOTE
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def response_times(
        file: CaptureFile,
        protocol: Annotated[
            ResponseProtocol,
            Field(description="'tcp' measures the time until data is acknowledged, the others request to reply."),
        ] = "http",
        display_filter: DisplayFilter = "",
        slowest: Annotated[int, Field(ge=0, le=100, description="How many of the slowest to list.")] = 10,
        keylog_file: KeylogFile = None,
        decode_as: DecodeAs = None,
    ) -> dict[str, Any]:
        """How fast servers answer: count, min, average, median, 95th percentile and max in milliseconds,
        with the slowest answers and their packet numbers. Use it when something "is slow".
        With pipelined HTTP only one reply per packet is counted."""
        path = input_file(file)
        field, to_ms, detail = RESPONSE_FIELDS[protocol]
        wanted = both(display_filter, field)
        columns = ["frame.number", field, "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", detail]
        reading: dict[str, Any] = {"decode_as": decode_as, "keylog_file": keylog_file}
        rows, cut = await all_rows(path, columns, wanted, **reading)
        if not rows:
            note = (
                f"No answered {protocol} requests matched. Check with protocol_hierarchy "
                "that the capture holds this protocol and both directions."
            )
            if protocol in ("http", "http2") and (await field_rows(path, ["frame.number"], "tls", limit=1))[0]:
                note += " The file has encrypted TLS traffic: " + (
                    "the keys in keylog_file do not seem to match it."
                    if keylog_file
                    else "to see HTTP inside it, pass keylog_file or store the keys with embed_tls_keys."
                )
            return {"protocol": protocol, "count": 0, "slowest": [], "note": note}
        timed = sorted(((decimal(r[1]) * to_ms, r) for r in rows), key=lambda x: x[0])
        times = [t for t, _ in timed]
        result: dict[str, Any] = {
            "protocol": protocol,
            "count": len(times),
            "min_ms": round(times[0], 3),
            "average_ms": round(statistics.fmean(times), 3),
            "median_ms": round(statistics.median(times), 3),
            "p95_ms": round(percentile(times, 95), 3),
            "max_ms": round(times[-1], 3),
            "slowest": [
                {
                    "packet": int(r[0]),
                    "time_ms": round(ms, 3),
                    "from": r[2] or r[3],
                    "to": r[4] or r[5],
                    detail: r[6],
                }
                for ms, r in reversed(timed[len(timed) - min(slowest, len(timed)) :])
            ],
        }
        if cut:
            result["note"] = PARTIAL_NOTE
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def packet_lengths(file: CaptureFile, display_filter: DisplayFilter = "") -> dict[str, Any]:
        """How packet sizes are distributed: number and share of packets per size range, with average, min and max.
        Many tiny packets point to chatty traffic or scans, many full-size ones to bulk transfer."""
        path = input_file(file)
        args = [*read_args(path), "-q", "-z", f"plen,tree{stat_filter(display_filter)}"]
        text = (await tshark(path, args)).stdout
        number = r"\s+(\d+|-)"
        rows = []
        for m in re.finditer(
            rf"^\s*(Packet Lengths|\d+-\d+|\d+ and greater)\s+(\d+)(?:\s+([\d.,]+|-){number}{number})?",
            text,
            re.M,
        ):
            row: dict[str, Any] = {"range": m[1], "packets": int(m[2])}
            if row["packets"]:
                row |= {"average": decimal(m[3]), "min": int(m[4]), "max": int(m[5])}
            rows.append(row)
        if not rows:
            raise WiresharkError("tshark gave no packet length table for this file.")
        total = rows.pop(0)
        for row in rows:
            row["percent"] = round(100 * row["packets"] / total["packets"], 2) if total["packets"] else 0.0
        return {
            "packets": total["packets"],
            "average": total.get("average"),
            "min": total.get("min"),
            "max": total.get("max"),
            "ranges": rows,
        }

    @mcp.tool(annotations=READ_ONLY)
    async def list_statistics(
        search: Annotated[str, Field(description="Part of a name, e.g. 'sip' or 'srt'. Empty: all.")] = "",
    ) -> dict[str, Any]:
        """Names of the statistics that run_statistic accepts, roughly 180 of them.
        Endings: tree = counters, srt = service response time, rtd = response time delay."""
        names = sorted(n for n in await known_statistics() if search.strip().lower() in n.lower())
        return {"total": len(names), "statistics": names}

    @mcp.tool(annotations=READ_ONLY)
    async def run_statistic(
        file: CaptureFile,
        statistic: Annotated[
            str, Field(description="A name from list_statistics, e.g. 'http,tree', 'dns,tree' or 'smb2,srt'.")
        ],
        display_filter: DisplayFilter = "",
        max_chars: Annotated[int, Field(ge=500, le=60_000, description="Longest text to return.")] = 20_000,
    ) -> dict[str, Any]:
        """Any built-in tshark statistic as text, for protocols without a tool of their own
        (http,tree; dns,tree; sip,stat; rtp,streams; smb2,srt ...). Find names with list_statistics."""
        name = statistic.strip()
        if name not in await known_statistics():
            raise WiresharkError(
                f"Unknown statistic {statistic!r}. Give a name exactly as list_statistics shows it "
                "(for example list_statistics(search='http')), without a filter or other additions. "
                "For streams use follow_stream."
            )
        path = input_file(file)
        if display_filter.strip() and name in _WITHOUT_FILTER:
            raise WiresharkError(
                f"The statistic {name} takes no display filter. Leave display_filter empty, or write the "
                "matching packets to a new file with filter_capture and use that file."
            )
        if name == "io,stat" and "," in display_filter:
            raise WiresharkError(
                "io,stat reads a comma as the start of another filter. Write the filter without commas "
                "(tcp.port == 80 || tcp.port == 443), or use traffic_over_time."
            )
        argument = name
        if name == "io,stat":
            argument += ",0"
        elif name.startswith("flow,"):
            argument += ",network"
        # Not as a read filter: that renumbers packets and hides the partners of matching ones.
        argument += stat_filter(display_filter)
        result = await tshark(path, [*read_args(path), "-q", "-z", argument])
        text, clipped = clip(result.stdout.strip("\n"), max_chars)
        return {"statistic": name, "text": text, "truncated": clipped or result.truncated}
