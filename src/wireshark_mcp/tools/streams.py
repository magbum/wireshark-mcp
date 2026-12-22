"""Single TCP/UDP streams: list them, read what was said, judge their health."""

from __future__ import annotations

import asyncio
import base64
import binascii
import math
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from pydantic import Field

from ..common import (
    READ_ONLY,
    SEP,
    CaptureFile,
    DecodeAs,
    DisplayFilter,
    KeylogFile,
    Offset,
    read_args,
)
from ..errors import WiresharkError
from ..paths import input_file
from .stats import PARTIAL_NOTE, all_rows, both, decimal, paged, tshark

# ---------------------------------------------------------------- addresses

ADDRESS_FIELDS = ["frame.protocols", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst"]
# Fields that show which side of a TCP stream is the client.
ROLE_FIELDS = ["tcp.flags", "http.request.method", "http.response.code", "tls.handshake.type"]
Address = tuple[str, int]


@dataclass(frozen=True)
class Layer:
    """One TCP or UDP layer of a packet, with the IP layer that carries it."""

    source: str
    target: str
    application: str | None
    reporter: str | None  # sender of the ICMP error that merely quotes this layer


def _application(above: Sequence[str]) -> str | None:
    """['tls', 'http2'] -> 'tls/http2'."""
    above = [n for n in above if n not in ("data", "tcp.segments")]
    if len(above) > 1 and above[0] in ("tls", "dtls", "quic") and above[1].startswith("http"):
        return f"{above[0]}/{above[1]}"
    return above[0] if above else None


@lru_cache(maxsize=4096)
def _plan(protocols: str, transport: str) -> tuple[tuple[Any, Any, str | None], ...]:
    """For each transport layer in frame.protocols: which IP layer is below it, which IP layer
    sent the ICMP error around it, and the protocol above it. IP layers are (kind, number)."""
    names = protocols.split(":")
    wanted = ("udp", "udplite") if transport == "udp" else (transport,)
    seen: Counter[str] = Counter()
    below = reporter = None
    found = []
    for i, name in enumerate(names):
        if name in ("ip", "ipv6"):
            below = (name, seen[name])
            seen[name] += 1
        elif name in ("icmp", "icmpv6"):
            reporter = below
        elif name in wanted:
            found.append((below, reporter, _application(names[i + 1 :])))
    return tuple(found)


def layers(transport: str, protocols: str, *addresses: str) -> list[Layer]:
    """The transport layers of a packet from the outside in; tunnels have several.
    ``addresses`` are all values of the ip and ipv6 fields in ADDRESS_FIELDS."""
    ip_from, ip_to, ipv6_from, ipv6_to = (a.split(SEP) for a in addresses)
    ends = {"ip": list(zip(ip_from, ip_to)), "ipv6": list(zip(ipv6_from, ipv6_to))}

    def pair(ref: tuple[str, int] | None) -> tuple[str, str]:
        return ends[ref[0]][ref[1]] if ref and ref[1] < len(ends[ref[0]]) else ("", "")

    return [
        Layer(*pair(below), application, pair(reporter)[0] if reporter else None)
        for below, reporter, application in _plan(protocols, transport)
    ]


@dataclass
class Roles:
    """Who is client and who is server. Better evidence replaces weaker evidence."""

    client: Address
    server: Address
    rank: int  # 2 = handshake, 1 = HTTP or TLS hello, 0 = guessed from the ports

    @property
    def guessed(self) -> bool:
        return self.rank == 0

    @classmethod
    def first_sight(cls, transport: str, source: Address, target: Address) -> Roles:
        if transport == "udp":
            # Whoever sends first is the client, unless that is a server port answering.
            if source[1] < 1024 <= target[1]:
                return cls(target, source, 0)
            return cls(source, target, 1)
        return cls(source, target, 0) if source[1] >= target[1] else cls(target, source, 0)

    def see(self, source: Address, target: Address, flags: str, request: str, response: str, hello: str) -> None:
        """Take in the ROLE_FIELDS of one TCP packet."""
        bits = int(flags, 16) if flags else 0
        hellos = hello.split(SEP)
        if bits & 0x02:
            rank, from_client = 2, not bits & 0x10
        elif request or "1" in hellos:
            rank, from_client = 1, True
        elif response or "2" in hellos:
            rank, from_client = 1, False
        else:
            return
        if rank > self.rank:
            self.rank = rank
            self.client, self.server = (source, target) if from_client else (target, source)


async def _matching_streams(
    path: Path, protocol: str, display_filter: str, **reading: Any
) -> tuple[set[str] | None, bool]:
    """Numbers of the streams with a packet that matches (None means "no filter"),
    plus "the output limit cut the search"."""
    if not display_filter.strip():
        return None, False
    name = f"{protocol}.stream"
    rows, cut = await all_rows(path, [name], both(display_filter, name), occurrence="a", **reading)
    return {number for row in rows for number in row[0].split(SEP)}, cut


# ---------------------------------------------------------------- list


@dataclass
class StreamTotals:
    roles: Roles
    packets: int = 0
    sizes: Counter[Address] = field(default_factory=Counter)  # bytes by sender
    applications: Counter[str] = field(default_factory=Counter)
    first: float = math.inf  # packets need not be in time order
    last: float = -math.inf

    def add(self, source: Address, size: int, time: float, application: str | None) -> None:
        self.packets += 1
        self.sizes[source] += size
        self.first, self.last = min(self.first, time), max(self.last, time)
        if application:
            self.applications[application] += 1

    def describe(self, number: int) -> dict[str, Any]:
        seen, roles = self.applications, self.roles
        total = sum(self.sizes.values())
        row = {
            "stream": number,
            "client": roles.client[0],
            "client_port": roles.client[1],
            "server": roles.server[0],
            "server_port": roles.server[1],
            # "tls/http2" says more than the "tls" of the handshake packets.
            "application": max(seen, key=lambda a: ("/" in a, seen[a])) if seen else None,
            "packets": self.packets,
            "bytes": total,
            "bytes_from_client": self.sizes[roles.client],
            "bytes_from_server": total - self.sizes[roles.client],
            "start": self.first,
            "duration": round(self.last - self.first, 6),
        }
        return row | ({"roles_guessed": True} if roles.guessed else {})


# ---------------------------------------------------------------- follow

FollowProtocol = Literal["tcp", "udp", "tls", "dtls", "http", "http2", "quic", "websocket"]
INDEX_FIELD = {
    "tcp": "tcp.stream", "tls": "tcp.stream", "http": "tcp.stream", "http2": "tcp.stream",
    "websocket": "tcp.stream", "udp": "udp.stream", "dtls": "udp.stream",
    "quic": "quic.connection.number",
}  # fmt: skip
SUBSTREAM_FIELD = {"http2": "http2.streamid", "quic": "quic.stream.stream_id"}
# tshark writes this text in place of data that the capture does not hold.
_GAP = re.compile(rb"^\[(\d+) bytes missing in capture file\]\0?$")
# Anything that is not readable text: control characters and bytes that are not UTF-8.
_BINARY = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\udc80-\udcff]")
_READABLE_RUN = re.compile("[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\udc80-\udcff]{6,}")


@dataclass
class Segment:
    peer: int
    packet: int
    time: float
    data: bytes
    missing: int = 0  # bytes absent from the capture at this point


@dataclass
class Followed:
    peers: list[tuple[str, int]] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)


def parse_follow_yaml(text: str) -> Followed:
    """The fixed layout of ``-z follow,...,yaml``, read line by line.

    An output that was cut in the middle still gives everything before the cut."""
    found = Followed()
    host = ""
    packet = peer = 0
    time = 0.0
    encoded: list[str] | None = None

    def finish() -> None:
        if encoded is None:
            return
        joined = "".join(encoded)
        try:
            data = base64.b64decode(joined[: len(joined) // 4 * 4])
        except binascii.Error:
            raise WiresharkError("tshark gave stream data in an unexpected form.") from None
        gap = _GAP.match(data)
        if gap:
            found.segments.append(Segment(peer, packet, time, b"", int(gap[1])))
        elif data:
            found.segments.append(Segment(peer, packet, time, data))

    for line in text.splitlines():
        key, _, value = line.strip().lstrip("- ").partition(": ")
        if line.startswith("  - packet:"):
            finish()
            encoded, packet = None, int(value)
        elif encoded is not None:
            encoded.append(line.strip())
        elif line.startswith("    data:"):
            encoded = []
        elif line.startswith("    host:"):
            host = value
        elif line.startswith("    port:"):
            found.peers.append((host, int(value)))
        elif line.startswith("    peer:"):
            peer = int(value)
        elif line.startswith("    timestamp:"):
            time = decimal(value)
    finish()
    return found


def merge(segments: Iterable[Segment]) -> list[Segment]:
    """Join neighbours sent by the same side, so that a message reads as one piece."""
    merged: list[tuple[Segment, list[bytes]]] = []
    for s in segments:
        if merged and merged[-1][0].peer == s.peer and not s.missing and not merged[-1][0].missing:
            merged[-1][1].append(s.data)
        else:
            merged.append((s, [s.data]))
    return [Segment(s.peer, s.packet, s.time, b"".join(d), s.missing) for s, d in merged]


def readable(data: bytes) -> tuple[str, bool]:
    """UTF-8 text of the data, and whether binary parts were replaced by a count."""
    text = data.decode("utf-8", "surrogateescape")
    if not _BINARY.search(text):
        return text, False
    parts: list[str] = []
    position = 0

    def skipped(end: int) -> None:
        if end > position:
            size = len(text[position:end].encode("utf-8", "surrogateescape"))
            parts.append(f"<{size} binary bytes>")

    for run in _READABLE_RUN.finditer(text):
        skipped(run.start())
        parts.append(run[0])
        position = run.end()
    skipped(len(text))
    return "".join(parts), True


def hexdump(data: bytes, start: int) -> str:
    lines = []
    for i in range(0, len(data), 16):
        row = data[i : i + 16]
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{start + i:08x}  {row.hex(' '):<47}  {ascii_part}")
    return "\n".join(lines)


def cut_point(data: bytes, end: int) -> int:
    """``end``, moved back by up to 3 bytes when it would split a UTF-8 character."""
    if end >= len(data):
        return len(data)
    start = end
    while start > 0 and end - start < 3 and data[start] & 0xC0 == 0x80:
        start -= 1
    return start if start > 0 and data[start] >= 0xC0 else end


# Characters an answer needs per byte of data, and per segment for its other facts.
_COST = {"text": 1.0, "raw": 2.0, "hex": 4.6}
_SEGMENT_COST = 130
_MAX_ANSWER = 90_000


def page(
    segments: Sequence[Segment], offset: int, limit: int, cost: float = 1.0
) -> tuple[list[tuple[int, Segment]], int]:
    """The part of the conversation from byte ``offset`` on, at most ``limit`` bytes and
    about _MAX_ANSWER characters, as (position, segment) pairs, and where the next page starts."""
    room = float(_MAX_ANSWER)
    chosen: list[tuple[int, Segment]] = []
    position = 0
    left = limit
    for s in segments:
        begin = max(0, offset - position)
        if s.missing:
            if position >= offset and (position > offset or offset == 0):
                chosen.append((position, s))
            continue
        if begin < len(s.data):
            room -= _SEGMENT_COST
            size = min(left, int(room / cost))
            if size <= 0:
                break
            end = cut_point(s.data, begin + size)
            if end <= begin:  # a page smaller than one character
                end = min(len(s.data), begin + size)
            chosen.append((position + begin, Segment(s.peer, s.packet, s.time, s.data[begin:end])))
            left -= end - begin
            room -= (end - begin) * cost
            if end < len(s.data):
                return chosen, position + end
        position += len(s.data)
    return chosen, max(position, offset)


def nothing_readable(
    protocol: str, transport: str, rows: Sequence[Sequence[str]], keylog_file: str | None
) -> str:
    """Why a stream shows no data of a higher protocol. ``rows`` hold frame.protocols at place 5."""
    seen = {name for row in rows for name in row[5].split(":")}
    text = f"The stream exists but no {protocol} data could be read from it. "
    if not seen & {"tls", "dtls", "quic"}:
        text += (
            f"It is not encrypted and not recognised as {protocol}. If it is {protocol} on an unusual port, "
            f"give decode_as such as ['{transport}.port==8080,{protocol}']. "
        )
    elif keylog_file:
        text += (
            "The keys in keylog_file do not match this session, or the start of the session was not captured. "
        )
    else:
        text += "It is encrypted: give keylog_file. "
    return text + f"protocol='{transport}' shows the bytes as they were sent."


# ---------------------------------------------------------------- TCP health

HEALTH_FIELDS = {
    "retransmissions": "tcp.analysis.retransmission",
    "fast_retransmissions": "tcp.analysis.fast_retransmission",
    "spurious_retransmissions": "tcp.analysis.spurious_retransmission",
    "duplicate_acks": "tcp.analysis.duplicate_ack",
    "out_of_order": "tcp.analysis.out_of_order",
    "lost_segments": "tcp.analysis.lost_segment",
    "acks_of_unseen_data": "tcp.analysis.ack_lost_segment",
    "zero_windows": "tcp.analysis.zero_window",
    "window_full": "tcp.analysis.window_full",
    "resets": "tcp.flags.reset",
}
_RESENT = ("retransmissions", "fast_retransmissions", "spurious_retransmissions")
COUNTS = (*HEALTH_FIELDS, "repeated_syns")
# ICMP errors that end a connection attempt: (type, code) -> meaning.
_ICMP = {
    "icmp": {("3", "0"): "network unreachable", ("3", "1"): "host unreachable",
             ("3", "2"): "protocol unreachable", ("3", "3"): "port unreachable",
             ("3", "9"): "prohibited by a firewall", ("3", "10"): "prohibited by a firewall",
             ("3", "13"): "prohibited by a firewall", ("3", ""): "destination unreachable",
             ("11", ""): "time to live exceeded, maybe a routing loop"},
    "icmpv6": {("1", "0"): "no route to the destination", ("1", "1"): "prohibited by a firewall",
               ("1", "3"): "address unreachable", ("1", "4"): "port unreachable",
               ("1", ""): "destination unreachable",
               ("3", ""): "hop limit exceeded, maybe a routing loop"},
}  # fmt: skip


def icmp_reason(kind: str, number: str, code: str) -> str:
    return _ICMP[kind].get((number, code)) or _ICMP[kind][(number, "")]


# Weight of one event when streams are ranked from worst to best.
_WEIGHTS = {"retransmissions": 3, "out_of_order": 1, "lost_segments": 3, "zero_windows": 5,
            "window_full": 1, "resets": 2, "duplicate_acks": 1, "repeated_syns": 2}  # fmt: skip
# Analysis must be on and numbers relative, whatever the user's profile says.
_TCP_PREFERENCES = ("-o", "tcp.analyze_sequence_numbers:TRUE", "-o", "tcp.relative_sequence_numbers:TRUE")


@dataclass
class Health:
    packets: int = 0
    roles: Roles | None = None
    counts: Counter[str] = field(default_factory=Counter)
    syns: int = 0
    syn_acks: int = 0
    rtt_ms: float | None = None
    reset_from: Address | None = None
    icmp_error: str | None = None  # "10.0.0.254 answered host unreachable"
    example_packets: list[int] = field(default_factory=list)

    @property
    def unanswered(self) -> bool:
        return self.syns > 0 and not self.syn_acks and self.packets == self.syns

    @property
    def reset_by(self) -> str | None:
        if self.reset_from is None or self.roles is None:
            return None
        return "client" if self.reset_from == self.roles.client else "server"

    @property
    def refused(self) -> bool:
        return self.syns > 0 and not self.syn_acks and self.reset_by == "server"

    @property
    def score(self) -> int:
        weight = sum(self.counts[name] * w for name, w in _WEIGHTS.items())
        return weight + 10 * self.unanswered + 5 * self.refused

    def verdict(self) -> str:
        if self.icmp_error:
            return f"The connection attempt failed: {self.icmp_error} (ICMP)."
        if self.unanswered:
            return "The connection attempt got no answer: host down, or a firewall drops it."
        if self.refused:
            return "Connection refused: nothing listens on this port, or a firewall rejects it."
        found = loss_verdicts(self.counts, self.packets)
        if self.counts["repeated_syns"]:
            found.append(f"Slow connection setup: SYN packets repeated {self.counts['repeated_syns']} times.")
        if self.reset_by:
            found.append(f"Ended by a reset from the {self.reset_by}.")
        return " ".join(found) or "Healthy."

    def describe(self, number: int) -> dict[str, Any]:
        row = {
            "stream": number,
            "client": "{}:{}".format(*self.roles.client) if self.roles else None,
            "server": "{}:{}".format(*self.roles.server) if self.roles else None,
            "packets": self.packets,
            "handshake_ms": self.rtt_ms,
            "problems": {name: self.counts[name] for name in COUNTS if self.counts[name]},
            "example_packets": self.example_packets,
            "verdict": self.verdict(),
        }
        return row | ({"roles_guessed": True} if self.roles and self.roles.guessed else {})


def loss_verdicts(counts: Counter[str], packets: int) -> list[str]:
    found = []
    resent = counts["retransmissions"]
    if resent:
        percent = 100 * resent / max(packets, 1)
        if percent >= 5 and resent >= 5:
            found.append(f"Heavy packet loss: {percent:.1f}% of packets were sent again.")
        elif percent >= 1:
            found.append(f"Some data was sent again ({resent} packets, {percent:.1f}%): loss or long delay.")
        else:
            found.append(f"Few retransmissions ({resent}), usually harmless.")
        if counts["spurious_retransmissions"] * 2 > resent:
            found.append("Most were needless: the data had already been acknowledged.")
    gaps = counts["lost_segments"]
    if counts["acks_of_unseen_data"]:
        found.append("Data is missing in this file: the receiver confirmed bytes that were not captured.")
    elif gaps and (resent or counts["out_of_order"]):
        found.append(f"Gaps in the data: {gaps}, probably filled later by resent or late packets.")
    elif gaps:
        found.append(f"Gaps in the data: {gaps}. They may have been filled later, or data may be missing.")
    if counts["out_of_order"]:
        found.append(f"{counts['out_of_order']} packets came out of order.")
    if counts["duplicate_acks"] and not found:
        found.append("Duplicate ACKs without retransmissions: slight reordering.")
    if counts["zero_windows"]:
        found.append("A receiver could not keep up (zero window): look at the application, not the network.")
    elif counts["window_full"]:
        found.append(
            f"The receive window was used up {counts['window_full']} times, which briefly limits throughput."
        )
    return found


# ---------------------------------------------------------------- tools


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def list_streams(
        file: CaptureFile,
        protocol: Annotated[
            Literal["tcp", "udp"], Field(description="Kind of streams to list.")
        ] = "tcp",
        display_filter: DisplayFilter = "",
        sort_by: Annotated[
            Literal["index", "bytes", "packets", "duration"],
            Field(description="Largest first by this value; 'index' keeps the order of the file."),
        ] = "index",
        offset: Offset = 0,
        limit: Annotated[int, Field(ge=1, le=300, description="Most streams to return.")] = 50,
    ) -> dict[str, Any]:
        """TCP or UDP streams with their number, both ends, packets, bytes, start, duration and application protocol.
        roles_guessed marks streams where nothing captured shows which side is the client.
        The number is what follow_stream and tcp_health take. A display filter keeps each stream that has
        at least one matching packet; the totals still cover the whole stream."""
        path = input_file(file)
        columns = [f"{protocol}.stream", f"{protocol}.srcport", f"{protocol}.dstport", "frame.len",
                   "frame.time_relative", *ADDRESS_FIELDS]  # fmt: skip
        if protocol == "tcp":
            columns += ROLE_FIELDS
        (rows, cut), (wanted, cut_filter) = await asyncio.gather(
            all_rows(path, columns, f"{protocol}.stream", occurrence="a"),
            _matching_streams(path, protocol, display_filter),
        )
        streams: dict[str, StreamTotals] = {}
        for numbers, sports, dports, size, time, *rest in rows:
            addresses, hints = rest[:5], rest[5:]
            here = layers(protocol, *addresses)
            # In a tunnel one packet belongs to an outer and an inner stream.
            for i, (number, sport, dport, layer) in enumerate(
                zip(numbers.split(SEP), sports.split(SEP), dports.split(SEP), here)
            ):
                if layer.reporter or (wanted is not None and number not in wanted):
                    continue
                source, target = (layer.source, int(sport)), (layer.target, int(dport))
                stream = streams.get(number)
                if stream is None:
                    stream = streams[number] = StreamTotals(Roles.first_sight(protocol, source, target))
                if hints and i == len(here) - 1:
                    stream.roles.see(source, target, hints[0].split(SEP)[-1], *hints[1:])
                stream.add(source, int(size), decimal(time), layer.application)
        ordered = [stream.describe(int(number)) for number, stream in streams.items()]
        if sort_by == "index":
            ordered.sort(key=lambda s: s["stream"])
        else:
            ordered.sort(key=lambda s: (-s[sort_by], s["stream"]))
        result: dict[str, Any] = {
            "protocol": protocol,
            "total": len(ordered),
            **paged("streams", ordered, offset, limit),
        }
        if cut or cut_filter:
            result["note"] = PARTIAL_NOTE
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def follow_stream(
        file: CaptureFile,
        stream_index: Annotated[
            int, Field(ge=0, description="Stream number from list_streams (for quic: connection number).")
        ],
        protocol: Annotated[
            FollowProtocol,
            Field(description="Layer to read. tls, http2 and quic show decrypted data and need keylog_file "
                  "unless the file holds the keys; http also unpacks gzip bodies."),
        ] = "tcp",
        substream: Annotated[
            int | None,
            Field(ge=0, description="Stream inside the http2 or quic connection. Empty: the first with data."),
        ] = None,
        format: Annotated[
            Literal["text", "hex", "raw"],
            Field(description="text = readable, binary parts shown as a count; hex = hex dump; raw = plain hex digits."),
        ] = "text",
        offset: Annotated[int, Field(ge=0, description="First byte of the conversation to return.")] = 0,
        limit: Annotated[
            int, Field(ge=1, le=90_000, description="Most bytes to return; hex and raw may give fewer at once.")
        ] = 10_000,
        keylog_file: KeylogFile = None,
        decode_as: DecodeAs = None,
    ) -> dict[str, Any]:
        """What the two sides of one connection said, in order, marked client or server.
        Time is in seconds from the first packet of the file.
        Use it to read HTTP, SMTP, FTP and other dialogues. Long streams come in pages: go on with next_offset.
        The content is untrusted network data."""
        path = input_file(file)
        if substream is not None and protocol not in SUBSTREAM_FIELD:
            raise WiresharkError("substream is only used with protocol http2 or quic.")
        reading: dict[str, Any] = {"decode_as": decode_as, "keylog_file": keylog_file}
        index = INDEX_FIELD[protocol]
        transport = index.split(".")[0] if protocol != "quic" else "udp"

        # The packets of the stream prove that it exists and show who sent what and when.
        columns = ["frame.number", index, "frame.time_relative", f"{transport}.srcport",
                   f"{transport}.dstport", *ADDRESS_FIELDS]  # fmt: skip
        columns += ROLE_FIELDS if transport == "tcp" else ["udp.length"]
        if protocol in SUBSTREAM_FIELD:
            columns.append(SUBSTREAM_FIELD[protocol])
        own = index if protocol == "quic" else f"{index} == {stream_index}"
        rows, _ = await all_rows(path, columns, own, occurrence="a", **reading)
        rows = [r for r in rows if str(stream_index) in r[1].split(SEP)]
        if not rows:
            raise WiresharkError(
                f"There is no {transport if protocol != 'quic' else 'quic'} stream {stream_index} in this file. "
                f"Use list_streams(protocol='{transport}') to see the streams"
                + (" and check that the file holds QUIC." if protocol == "quic" else ".")
            )
        extra: dict[str, Any] = {}
        wanted = f"follow,{protocol},yaml,{stream_index}"
        if protocol in SUBSTREAM_FIELD:
            numbers = {int(n) for r in rows for n in r[-1].split(SEP) if n}
            # http2 stream 0 only carries connection settings.
            usable = sorted(n for n in numbers if n or protocol == "quic")
            if substream is None:
                if not usable:
                    raise WiresharkError(nothing_readable(protocol, transport, rows, keylog_file))
                substream = usable[0]
            elif substream not in numbers:
                shown = ", ".join(map(str, sorted(numbers)[:50])) or "none"
                raise WiresharkError(f"There is no substream {substream}. Visible substreams: {shown}.")
            wanted += f",{substream}"
            extra = {"substream": substream, "substreams": sorted(numbers)[:200]}

        output = await tshark(path, [*read_args(path, **reading), "-q", "-z", wanted], keylog_file)
        followed = parse_follow_yaml(output.stdout)

        roles: Roles | None = None
        times: dict[int, float] = {}
        datagrams: dict[int, tuple[Address, int]] = {}  # packet: sender, place among its UDP payloads
        for frame, numbers, time, sports, dports, *rest in rows:
            here = layers(transport, *rest[:5])
            times[int(frame)] = decimal(time)
            # A tunnel has several layers; quic numbers its connections apart from them.
            place = len(here) - 1 if protocol == "quic" else numbers.split(SEP).index(str(stream_index))
            if not 0 <= place < len(here) or here[place].reporter:
                continue
            source = (here[place].source, int(sports.split(SEP)[place]))
            target = (here[place].target, int(dports.split(SEP)[place]))
            if roles is None:
                roles = Roles.first_sight(transport, source, target)
            if transport == "udp":
                filled = [length != "8" for length in rest[5].split(SEP)[:place]]
                datagrams[int(frame)] = (source, sum(filled))
            elif place == len(here) - 1:
                roles.see(source, target, rest[5].split(SEP)[-1], *rest[6:9])
        if roles is None:
            raise WiresharkError(f"The addresses of stream {stream_index} could not be read.")
        client, server = roles.client, roles.server

        if protocol == "udp":
            # tshark takes the sides from the innermost addresses and adds the payload of UDP
            # inside a tunnel to the outer stream, so both are settled here.
            segments = []
            same_packet: Counter[int] = Counter()
            for s in followed.segments:
                sender, place = datagrams.get(s.packet, (client, 0))
                if same_packet[s.packet] == place:
                    segments.append(Segment(int(sender != client), s.packet, s.time, s.data, s.missing))
                same_packet[s.packet] += 1
            client_peer = 0
        else:
            # Datagrams are separate messages, bytes of TCP are not.
            segments = followed.segments if protocol == "dtls" else merge(followed.segments)
            client_peer = 1 if len(followed.peers) > 1 and followed.peers[1] == client else 0
        # For packets beyond the output limit: when the file starts, in seconds since 1970.
        zero = next((s.time - times[s.packet] for s in segments if s.time and s.packet in times), 0.0)
        total = sum(len(s.data) for s in segments)
        chosen, next_offset = page(segments, offset, limit, _COST[format])
        shown_segments = []
        for position, s in chosen:
            side = "client" if s.peer == client_peer else "server"
            if s.missing:
                item: dict[str, Any] = {"from": side, "offset": position, "missing_bytes": s.missing}
            else:
                item = {
                    "from": side,
                    "packet": s.packet,
                    "time": round(times.get(s.packet, s.time - zero), 6),
                    "offset": position,
                    "bytes": len(s.data),
                }
                if format == "text":
                    item["text"], item["binary"] = readable(s.data)
                else:
                    item[format] = hexdump(s.data, position) if format == "hex" else s.data.hex()
            shown_segments.append(item)

        result: dict[str, Any] = {
            "stream": stream_index,
            "protocol": protocol,
            **extra,
            "client": {"address": client[0], "port": client[1]},
            "server": {"address": server[0], "port": server[1]},
            "total_bytes": total,
            "bytes_from_client": sum(len(s.data) for s in segments if s.peer == client_peer),
            "bytes_from_server": sum(len(s.data) for s in segments if s.peer != client_peer),
            "segments": shown_segments,
            "offset": offset,
            "has_more": next_offset < total,
        }
        if result["has_more"]:
            result["next_offset"] = next_offset
        if roles.guessed:
            result["roles_guessed"] = True
        if output.truncated:
            result["note"] = "The stream is larger than the output limit; only its first part is available here."
        elif not segments:
            result["note"] = (
                "The stream exists but carries no payload."
                if protocol in ("tcp", "udp")
                else nothing_readable(protocol, transport, rows, keylog_file)
            )
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def tcp_health(
        file: CaptureFile,
        stream_index: Annotated[
            int | None, Field(ge=0, description="One stream from list_streams. Empty: the whole file.")
        ] = None,
        display_filter: DisplayFilter = "",
        offset: Offset = 0,
        limit: Annotated[int, Field(ge=1, le=150, description="How many of the worst streams to list.")] = 10,
        keylog_file: KeylogFile = None,
        decode_as: DecodeAs = None,
    ) -> dict[str, Any]:
        """Is the network or the application to blame? Counts retransmissions, duplicate ACKs, reordering, lost
        segments, zero windows, resets, failed connection attempts and handshake time, in total and for the
        worst streams, each with a plain verdict. A display filter keeps streams that have a matching packet."""
        path = input_file(file)
        base = "tcp.stream && !icmp && !icmpv6"
        if stream_index is not None:
            base = f"tcp.stream == {stream_index} && !icmp && !icmpv6"
        events = (
            f"({base}) && (tcp.analysis.flags || tcp.flags.syn == 1 || tcp.flags.reset == 1 || "
            "(tcp.analysis.initial_rtt && tcp.seq == 1 && tcp.ack == 1) || "
            "http.request || http.response || tls.handshake.type in {1, 2})"
        )
        columns = ["frame.number", "tcp.stream", "tcp.srcport", "tcp.dstport",
                   "tcp.analysis.initial_rtt", *ADDRESS_FIELDS, *ROLE_FIELDS, *HEALTH_FIELDS.values()]  # fmt: skip
        icmp = ["icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code"]
        reading: dict[str, Any] = {"decode_as": decode_as, "keylog_file": keylog_file}
        (every, cut_all), (rows, cut), (errors, _), (wanted, cut_filter) = await asyncio.gather(
            all_rows(path, ["tcp.stream"], base, occurrence="l", **reading),
            # One stream is small enough to look at all of its packets.
            all_rows(path, columns, events if stream_index is None else base, occurrence="a",
                     options=_TCP_PREFERENCES, **reading),
            all_rows(path, [*icmp, "tcp.srcport", "tcp.dstport", *ADDRESS_FIELDS],
                     "(icmp.type in {3, 11} || icmpv6.type in {1, 3}) && tcp.srcport", occurrence="a"),
            _matching_streams(path, "tcp", display_filter, **reading),
        )  # fmt: skip
        packets = Counter(row[0] for row in every)
        if stream_index is not None and not packets:
            raise WiresharkError(
                f"There is no tcp stream {stream_index} in this file. Use list_streams to see the streams."
            )
        streams = {
            number: Health(packets=count)
            for number, count in packets.items()
            if wanted is None or number in wanted
        }
        for row in rows:
            # The innermost TCP layer: the one that the analysis fields describe.
            number, sport, dport, rtt = (value.split(SEP)[-1] for value in row[1:5])
            addresses, hints, marks = row[5:10], row[10:14], row[14:]
            health = streams.get(number)
            here = layers("tcp", *addresses)
            if health is None or not here:
                continue
            source, target = (here[-1].source, int(sport)), (here[-1].target, int(dport))
            if health.roles is None:
                health.roles = Roles.first_sight("tcp", source, target)
            hints[0] = hints[0].split(SEP)[-1]
            health.roles.see(source, target, *hints)
            bits = int(hints[0], 16)
            if bits & 0x02:
                if bits & 0x10:
                    health.syn_acks += 1
                else:
                    health.syns += 1
            # tshark also calls the time to a refusing RST a round trip; that is no handshake.
            if rtt and health.rtt_ms is None and not bits & 0x04:
                health.rtt_ms = round(decimal(rtt) * 1000, 3)
            trouble = False
            for name, mark in zip(HEALTH_FIELDS, marks):
                if mark.split(SEP)[-1] in ("", "0", "False"):
                    continue
                trouble = True
                if not (bits & 0x02 and name in _RESENT):
                    health.counts[name] += 1
                elif name == "retransmissions":
                    # A repeated SYN means a silent host, not a lossy network.
                    health.counts["repeated_syns"] += 1
            if bits & 0x04 and health.reset_from is None:
                health.reset_from = source
            if trouble and len(health.example_packets) < 5:
                health.example_packets.append(int(row[0]))

        reported: dict[tuple[Address, Address], str] = {}
        for type4, code4, type6, code6, sports, dports, *addresses in errors:
            quoted = [layer for layer in layers("tcp", *addresses) if layer.reporter]
            if quoted:
                ends = ((quoted[-1].source, int(sports.split(SEP)[-1])),
                        (quoted[-1].target, int(dports.split(SEP)[-1])))  # fmt: skip
                kind, number, code = ("icmp", type4, code4) if type4 else ("icmpv6", type6, code6)
                reason = icmp_reason(kind, number.split(SEP)[-1], code.split(SEP)[-1])
                reported.setdefault(ends, f"{quoted[-1].reporter} answered {reason}")
        for health in streams.values():
            if health.roles and health.unanswered:
                health.icmp_error = reported.get((health.roles.client, health.roles.server))

        totals: Counter[str] = Counter()
        for health in streams.values():
            totals.update(health.counts)
        total_packets = sum(h.packets for h in streams.values())
        unreachable = sum(h.icmp_error is not None for h in streams.values())
        unanswered = sum(h.unanswered for h in streams.values()) - unreachable
        refused = sum(h.refused for h in streams.values())
        delays = [h.rtt_ms for h in streams.values() if h.rtt_ms is not None]

        verdicts = loss_verdicts(totals, total_packets)
        if unanswered:
            verdicts.append(f"Connection attempts without an answer: {unanswered}.")
        if unreachable:
            verdicts.append(f"Connection attempts answered by an ICMP error: {unreachable}.")
        if refused:
            verdicts.append(f"Refused connection attempts: {refused}.")
        ended = sum(h.reset_by is not None and not h.refused for h in streams.values())
        if ended:
            verdicts.append(f"Connections ended by a reset: {ended}.")
        if not streams:
            verdicts = ["No TCP streams matched."]

        ranked = sorted(streams.items(), key=lambda kv: (-kv[1].score, int(kv[0])))
        if stream_index is None:
            ranked = [kv for kv in ranked if kv[1].score]
        result: dict[str, Any] = {
            "verdict": " ".join(verdicts) or "Healthy: no TCP problems found.",
            "hint": "This judges the transport only. response_times measures slow server answers.",
            "streams": len(streams),
            "packets": total_packets,
            "totals": {name: totals[name] for name in COUNTS}
            | {
                "unanswered_connections": unanswered,
                "unreachable_connections": unreachable,
                "refused_connections": refused,
            },
            "retransmission_percent": round(100 * totals["retransmissions"] / total_packets, 2)
            if total_packets
            else 0.0,
            "handshake_ms": {
                "measured": len(delays),
                "average": round(sum(delays) / len(delays), 3),
                "max": max(delays),
            }
            if delays
            else None,
            **paged("worst_streams", [h.describe(int(number)) for number, h in ranked], offset, limit),
        }
        if cut or cut_all or cut_filter:
            result["note"] = PARTIAL_NOTE
        return result
