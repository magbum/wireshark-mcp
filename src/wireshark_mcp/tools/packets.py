"""Reading, counting and searching packets."""

from __future__ import annotations

import asyncio
import base64
import html
import json
import re
from collections import Counter
from collections.abc import AsyncIterator, Iterable, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from pydantic import Field

from .. import runner
from ..common import (
    COLUMNS, READ_ONLY, SEP, CaptureFile, DecodeAs, DisplayFilter, KeylogFile, Offset, clip, number,
    read_args, unescape,
)
from ..errors import WiresharkError
from ..paths import input_file

PacketNumber = Annotated[
    int, Field(ge=1, le=2**32 - 1, description="Number of the packet in the file, from 1.")
]
Limit = Annotated[int, Field(ge=1, le=500, description="Most items to return.")]

LIST_FIELDS = (
    "frame.time_relative", "_ws.col.def_src", "_ws.col.def_dst",
    "_ws.col.protocol", "frame.len", "_ws.col.info",
)
FIELD_NAME = re.compile(r"\w[\w.\-]*(#-?\d+)?", re.ASCII)
LAYER_NAME = re.compile(r"\w[\w.\-]*", re.ASCII)

# Names from older versions that tshark treats as the same field as the new name.
OLD_COLUMNS = {
    "_ws.col.No.": "_ws.col.number",
    "_ws.col.Time": "_ws.col.cls_time",
    "_ws.col.Source": "_ws.col.def_src",
    "_ws.col.Destination": "_ws.col.def_dst",
    "_ws.col.Protocol": "_ws.col.protocol",
    "_ws.col.Length": "_ws.col.packet_length",
    "_ws.col.Info": "_ws.col.info",
}
OLD_PROTOCOLS = {"ssl": "tls", "bootp": "dhcp"}

MAX_VALUE = 4_000
MAX_PAGE = 90_000  # characters of JSON in one answer

Value = str | list[str] | None


# ---------------------------------------------------------------- running tshark


def _args(path: Path, display_filter: str, options: dict[str, Any]) -> list[str]:
    return [*read_args(path, display_filter, **options), "-o", COLUMNS]


def _real_name(field: str) -> str:
    protocol, dot, rest = field.partition(".")
    return OLD_COLUMNS.get(field) or OLD_PROTOCOLS.get(protocol, protocol) + dot + rest


def _asked(fields: Sequence[str]) -> list[str]:
    """What to pass to -e: the packet number, then every field once.

    tshark fills only the last of several -e options that name the same field.
    """
    return list(dict.fromkeys(["frame.number", *map(_real_name, fields)]))


def _places(fields: Sequence[str]) -> list[int]:
    """Where the packet number and each of ``fields`` are in an output line."""
    asked = _asked(fields)
    return [0, *(asked.index(_real_name(name)) for name in fields)]


def _field_args(
    path: Path, fields: Sequence[str], display_filter: str, options: dict[str, Any]
) -> list[str]:
    args = _args(path, display_filter, options)
    args += ["-T", "fields", "-E", "separator=/t", "-E", f"aggregator={SEP}"]
    for name in _asked(fields):
        args += ["-e", name]
    return args


def _explained(problem: str) -> WiresharkError:
    """The message of tshark, without its long lists and with the tool that helps."""
    text, *listed = re.split(r"\n(?:tshark: )?Valid (?:protocols|layer types)\b", problem, maxsplit=1)
    if listed:
        text += "\nUse list_decode_as to find layer types and protocol names for decode_as."
    elif "aren't valid:" in text or "is not a valid protocol or protocol field" in text:
        text += "\nUse search_fields to find the right field name."
    return WiresharkError(text)


async def _run(tool: str, args: list[str], path: Path) -> runner.Result:
    """Like runner.run, but an empty answer from a file that was cut short is no error."""
    result = await runner.run(tool, args, cache_files=[path], check=False)
    if result.returncode and not result.truncated and "cut short" not in result.stderr:
        raise _explained(
            result.stderr[:4000] or f"{tool} failed with exit code {result.returncode}."
        )
    return result


async def _page(
    path: Path,
    fields: Sequence[str],
    display_filter: str,
    options: dict[str, Any],
    offset: int,
    limit: int,
) -> tuple[list[list[str]], bool]:
    """Raw values (packet number first) of one page, and whether more packets match."""
    args = _field_args(path, fields, display_filter, options)
    try:
        page = await runner.run_lines("tshark", args, offset=offset, limit=limit)
    except WiresharkError as error:
        raise _explained(str(error)) from None
    places = _places(fields)
    return [_split(line, places) for line in page.lines], page.more


async def _whole_file(
    path: Path, fields: Sequence[str], display_filter: str, options: dict[str, Any]
) -> AsyncIterator[list[str]]:
    """All output lines (packet number first), in batches.

    When the output limit ends tshark, the next batch starts after the last packet seen.
    """
    last = 0
    while True:
        part = display_filter
        if last:
            part = f"frame.number > {last}" + (f" && ({part})" if part.strip() else "")
        result = await _run("tshark", _field_args(path, fields, part, options), path)
        lines = result.stdout.split("\n")
        lines.pop()  # empty, or cut by the limit
        yield lines
        if not result.truncated:
            return
        if not lines:
            raise WiresharkError("The value of one packet is too long. Choose other fields.")
        last = int(lines[-1].split("\t", 1)[0])


async def _packet_total(path: Path) -> int:
    result = await _run("capinfos", ["-M", "-c", str(path)], path)
    found = re.search(r"^Number of packets:\s*(\d+)", result.stdout, re.MULTILINE)
    return int(found[1]) if found else 0


async def _one_packet(
    path: Path, packet_number: int, options: dict[str, Any], output: list[str]
) -> runner.Result:
    """Output for one packet. tshark stops there instead of reading the rest of the file."""
    args = _args(path, f"frame.number == {packet_number}", options)
    result = await _run("tshark", [*args, "-c", str(packet_number), *output], path)
    text = result.stdout.strip()
    # Each format has its own way to say "nothing": no text, an empty list, XML without a packet.
    if text in ("", "[]") or (text.startswith("<?xml") and "<packet>" not in text):
        total = await _packet_total(path)
        raise WiresharkError(f"There is no packet {packet_number}: the file has {total} packets.")
    return result


# ---------------------------------------------------------------- values


def _split(line: str, places: Sequence[int]) -> list[str]:
    values = line.split("\t")
    return [values[i] if i < len(values) else "" for i in places]


def _short(text: str, limit: int = MAX_VALUE) -> str:
    return text if len(text) <= limit else f"{text[:limit]}... (+{len(text) - limit} characters)"


def _value(raw: str) -> Value:
    """Undo tshark's escaping; several values of one field become a list."""
    if not raw:
        return None
    text = unescape(_short(raw))
    return text.split(SEP) if SEP in text else text


def _check_fields(fields: Sequence[str]) -> list[str]:
    names = list(dict.fromkeys(name.strip() for name in fields))
    for name in names:
        if not FIELD_NAME.fullmatch(name):
            raise WiresharkError(
                f"{name!r} is not a field name. Expected a form such as 'ip.src' or 'http.host'."
            )
    return names


def _both(first: str, second: str) -> str:
    return " && ".join(f"({part.strip()})" for part in (first, second) if part.strip())


async def _packet_list(
    path: Path,
    display_filter: str,
    options: dict[str, Any],
    offset: int,
    limit: int,
    extra: Sequence[str] = (),
) -> dict[str, Any]:
    rows, more = await _page(path, [*LIST_FIELDS, *extra], display_filter, options, offset, limit)

    def packet(row: list[str]) -> dict[str, Any]:
        time, source, destination, protocol, length, info = row[1:7]
        return {
            "number": int(row[0]),
            "time": number(time),
            "source": _value(source),
            "destination": _value(destination),
            "protocol": _value(protocol),
            "length": number(length),
            "info": _value(info),
            **{name: _value(raw) for name, raw in zip(extra, row[7:])},
        }

    return _paged("packets", map(packet, rows), offset, more)


def _paged(
    key: str, items: Iterable[dict[str, Any]], offset: int, more: bool
) -> dict[str, Any]:
    """One page of a list. It ends early when it gets too large for one answer."""
    kept: list[dict[str, Any]] = []
    size = 0
    for item in items:
        length = len(json.dumps(item, ensure_ascii=False))
        if kept and size + length > MAX_PAGE:
            more = True
            break
        kept.append(item if length <= MAX_PAGE else _shorten(item, 500))
        size += length
    answer = {key: kept, "offset": offset, "has_more": more}
    if more:
        answer["next_offset"] = offset + len(kept)
    return answer


# ---------------------------------------------------------------- one packet


def _layer_list(pdml: str) -> list[dict[str, Any]]:
    """Top level layers. Read line by line: packet text can make the XML invalid."""
    layers = []
    for tag in re.findall(r"^  <proto (.*)>$", pdml, re.MULTILINE):
        have = {k: html.unescape(v) for k, v in re.findall(r'(\w+)="([^"]*)"', tag)}
        if have.get("name") in ("geninfo", "fake-field-wrapper"):
            continue
        layers.append({
            "name": have.get("name"),
            "summary": _short(have.get("showname", ""), 500),
            "offset": number(have.get("pos", "")),
            "size": number(have.get("size", "")),
        })
    return layers


def _shorten(value: Any, limit: int) -> Any:
    if isinstance(value, dict):
        return {k: _shorten(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_shorten(v, limit) for v in value]
    return _short(value, limit) if isinstance(value, str) else value


def _fit_json(layers: dict[str, Any], max_chars: int) -> tuple[dict[str, Any], bool, list[str]]:
    """Make layers fit: first shorten long values, then leave out the largest layers."""

    def size(value: Any) -> int:
        return len(json.dumps(value, ensure_ascii=False))

    if size(layers) <= max_chars:
        return layers, False, []
    for limit in (1000, 200, 60):
        layers = _shorten(layers, limit)
        if size(layers) <= max_chars:
            return layers, True, []
    left_out = []
    while layers and size(layers) > max_chars:
        largest = max(layers, key=lambda name: size(layers[name]))
        left_out.append(largest)
        del layers[largest]
    return layers, True, left_out


def _is_filtered(layer: Any) -> bool:
    """tshark leaves {"filtered": name} in place of a layer that was not asked for."""
    if isinstance(layer, list):
        return all(_is_filtered(item) for item in layer)
    return isinstance(layer, dict) and set(layer) == {"filtered"}


def _hexdump(data: bytes, start: int) -> str:
    lines = []
    for i in range(0, len(data), 16):
        part = data[i : i + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in part)
        lines.append(f"{start + i:04x}  {part.hex(' '):<47}  {text}")
    return "\n".join(lines)


# ---------------------------------------------------------------- search


def _any_case(char: str, encoding: str) -> str:
    """Regular expression for one character in both cases, written as bytes.

    Wireshark matches bytes, so it can ignore case only in ASCII.
    """
    if char.isascii() and char.isalnum() and encoding != "utf-16-le":
        return char
    forms = {form.encode(encoding): None for form in (char, char.lower(), char.upper())}
    parts = ["".join(f"\\x{b:02x}" for b in form) for form in forms]
    return f"(?-i:{'|'.join(parts)})"


def _regex_bytes(pattern: str, case_sensitive: bool) -> str:
    """Turn non-ASCII characters of a regular expression into bytes."""
    out = []
    in_class = escaped = False
    for char in pattern:
        if ord(char) > 126 or ord(char) < 32:
            if ord(char) > 126 and in_class:
                raise WiresharkError(
                    f"The character {char!r} cannot be used inside [...], because Wireshark "
                    "compares bytes. Write the alternatives as (a|b) instead."
                )
            if escaped:
                out.pop()  # an escaped ordinary character is the character itself
            if case_sensitive or ord(char) < 32:
                char = "(?:" + "".join(f"\\x{b:02x}" for b in char.encode()) + ")"
                char = char[3:-1] if in_class else char
            else:
                char = _any_case(char, "utf-8")
            escaped = False
        elif escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        out.append(char)
    return "".join(out)


def _search_test(search: str, kind: str, case_sensitive: bool, encoding: str) -> str:
    """The operator and value of a display filter, e.g. ``contains "\\x47\\x45"``."""
    if not search:
        raise WiresharkError("The search text is empty.")
    if kind == "regex":
        pattern = _regex_bytes(search, case_sensitive)
        if case_sensitive:
            pattern = f"(?-i){pattern}"  # "matches" ignores case by default
        quoted = pattern.replace("\\", "\\\\").replace('"', '\\"')
        return f'matches "{quoted}"'
    if kind == "hex":
        digits = re.sub(r"0x|[\s:,\-]", "", search, flags=re.IGNORECASE)
        try:
            data = bytes.fromhex(digits)
        except ValueError:
            data = b""
        if not data:
            raise WiresharkError(
                f"{search!r} is not hex. Expected pairs of digits such as 'de ad be ef'."
            )
    else:
        try:
            data = search.encode(encoding)
            if not case_sensitive and search.lower() != search.upper():
                pattern = "".join(_any_case(char, encoding) for char in search)
                return 'matches "{}"'.format(pattern.replace("\\", "\\\\"))
        except UnicodeEncodeError:
            raise WiresharkError(f"This text cannot be written in {encoding}.") from None
    return 'contains "{}"'.format("".join(f"\\x{b:02x}" for b in data))


SCOPES = {
    "bytes": ("frame",),
    "payload": ("tcp.payload", "udp.payload"),
    "http_body": ("http.file_data",),
    "info": ("_ws.col.info",),
}


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def list_packets(
        file: CaptureFile,
        display_filter: DisplayFilter = "",
        offset: Offset = 0,
        limit: Limit = 50,
        columns: Annotated[
            list[str] | None,
            Field(description="More fields for each packet, e.g. ['tcp.stream', 'frame.time_utc']."),
        ] = None,
        decode_as: DecodeAs = None,
        keylog_file: KeylogFile = None,
    ) -> dict[str, Any]:
        """The packet list as in the Wireshark main window: number, seconds since the first packet,
        source, destination, protocol, length and info. Use a display filter to narrow it down and
        get_packet for the details of one packet.
        """
        path = input_file(file)
        options = {"decode_as": decode_as, "keylog_file": keylog_file}
        extra = _check_fields(columns or [])
        return await _packet_list(path, display_filter, options, offset, limit, extra)

    @mcp.tool(annotations=READ_ONLY)
    async def get_packet(
        file: CaptureFile,
        packet_number: PacketNumber,
        detail: Annotated[
            Literal["tree", "json", "layers"],
            Field(description="tree: readable text. json: field names and values. "
                              "layers: only one summary line for each protocol layer."),
        ] = "tree",
        layers: Annotated[
            list[str] | None,
            Field(description="Show details of these protocols only, e.g. ['http', 'tcp']."),
        ] = None,
        max_chars: Annotated[
            int, Field(ge=500, le=90_000, description="Longer details are cut.")
        ] = 30_000,
        decode_as: DecodeAs = None,
        keylog_file: KeylogFile = None,
    ) -> dict[str, Any]:
        """Everything Wireshark decoded in one packet. Take the number from list_packets.
        For a large packet name the layers you need; truncated tells that something was cut.
        """
        path = input_file(file)
        options = {"decode_as": decode_as, "keylog_file": keylog_file}
        names = [name.strip().lower() for name in layers or []]
        for name in names:
            if not LAYER_NAME.fullmatch(name):
                raise WiresharkError(f"{name!r} is not a protocol name such as 'http' or 'tcp'.")
        answer: dict[str, Any] = {"packet_number": packet_number, "detail": detail}

        async def all_layers() -> list[dict[str, Any]]:
            output = ["-T", "pdml", "-J", "frame"]
            return _layer_list((await _one_packet(path, packet_number, options, output)).stdout)

        async def no_such_layer() -> WiresharkError:
            have = ", ".join(str(layer["name"]) for layer in await all_layers())
            return WiresharkError(
                f"Packet {packet_number} has no layer {', '.join(names)}. It has: {have}."
            )

        if detail == "layers":
            found = [x for x in await all_layers() if not names or x["name"] in names]
            if not found:
                raise await no_such_layer()
            return answer | {"layers": found, "truncated": False}

        if detail == "tree":
            output = ["-O", ",".join(names)] if names else ["-V"]
            result = await _one_packet(path, packet_number, options, output)
            # Layers that were not asked for are single lines without indented details.
            if names and not re.search(r"^ +\S", result.stdout, re.MULTILINE):
                if not any(layer["name"] in names for layer in await all_layers()):
                    raise await no_such_layer()
            text, cut = clip(result.stdout.strip("\n"), max_chars)
            return answer | {"text": text, "truncated": cut or result.truncated}

        output = ["-T", "json", "--no-duplicate-keys"]
        if names:
            output += ["-J", " ".join(names)]
        try:
            result = await _one_packet(path, packet_number, options, output)
        except WiresharkError as error:
            if names and "aren't valid" in str(error):
                raise await no_such_layer() from None
            raise
        try:
            tree = json.loads(result.stdout, strict=False)[0]["_source"]["layers"]
        except (ValueError, LookupError):
            raise WiresharkError(
                "This packet is too large or unusual for JSON. Use detail='tree' or name layers."
            ) from None
        tree = {name: layer for name, layer in tree.items() if not _is_filtered(layer)}
        if not tree:
            raise await no_such_layer()
        tree, cut, left_out = _fit_json(tree, max_chars)
        answer |= {"layers": tree, "truncated": cut}
        if left_out:
            answer["left_out_layers"] = left_out
        return answer

    @mcp.tool(annotations=READ_ONLY)
    async def get_packet_bytes(
        file: CaptureFile,
        packet_number: PacketNumber,
        format: Annotated[
            Literal["hexdump", "hex", "base64"], Field(description="How to write the bytes.")
        ] = "hexdump",
        offset: Annotated[int, Field(ge=0, description="First byte to return.")] = 0,
        max_bytes: Annotated[int, Field(ge=1, le=16_384, description="Most bytes to return.")] = 2048,
    ) -> dict[str, Any]:
        """The raw bytes of one packet as captured, from the link layer on.
        Use it to check a decoding by hand or to look at data that Wireshark does not decode.
        """
        path = input_file(file)
        # Without protocols the packets before this one are passed over quickly.
        output = ["--only-protocols", "frame", "-T", "jsonraw", "-j", "frame"]
        result = await _one_packet(path, packet_number, {}, output)
        try:
            layers = json.loads(result.stdout, strict=False)[0]["_source"]["layers"]
        except (ValueError, LookupError):
            raise WiresharkError(f"The bytes of packet {packet_number} could not be read.") from None
        # A packet without any captured byte has no frame_raw.
        data = bytes.fromhex(layers.get("frame_raw", [""])[0])
        part = data[offset : offset + max_bytes]
        if format == "hexdump":
            text = _hexdump(part, offset)
        else:
            text = part.hex() if format == "hex" else base64.b64encode(part).decode()
        return {
            "packet_number": packet_number,
            "format": format,
            "data": text,
            "offset": offset,
            "returned_bytes": len(part),
            "captured_bytes": len(data),
            "truncated": offset + len(part) < len(data),
        }

    @mcp.tool(annotations=READ_ONLY)
    async def extract_fields(
        file: CaptureFile,
        fields: Annotated[
            list[str],
            Field(min_length=1, max_length=50,
                  description="Wireshark field names, e.g. ['ip.src', 'http.host']."),
        ],
        display_filter: DisplayFilter = "",
        offset: Offset = 0,
        limit: Limit = 100,
        unique: Annotated[
            bool,
            Field(description="Return each different value (or combination) once with the number of "
                              "packets that have it, most frequent first."),
        ] = False,
        decode_as: DecodeAs = None,
        keylog_file: KeylogFile = None,
    ) -> dict[str, Any]:
        """Chosen fields of packets as a table, e.g. all DNS names or TLS server names.
        Packets that have none of the fields are skipped; a field with several values is a list.
        With unique=true it answers "which values occur and how often" for the whole file.
        """
        path = input_file(file)
        options = {"decode_as": decode_as, "keylog_file": keylog_file}
        names = _check_fields(fields)
        having_any = _both(display_filter, " || ".join(map(_real_name, names)))
        if not unique:
            rows, more = await _page(path, names, having_any, options, offset, limit)
            items = (
                {"packet": int(row[0]), **{n: _value(raw) for n, raw in zip(names, row[1:])}}
                for row in rows
            )
            return _paged("rows", items, offset, more)

        counts: Counter[tuple[str, ...]] = Counter()
        packets = 0
        places = _places(names)[1:]
        async for lines in _whole_file(path, names, having_any, options):
            packets += len(lines)
            for line in lines:
                values = _split(line, places)
                if len(names) == 1:
                    # Count every value of the field, but only once for each packet.
                    counts.update((value,) for value in dict.fromkeys(values[0].split(SEP)))
                else:
                    counts[tuple(values)] += 1
        ranked = counts.most_common()
        items = (
            {"count": count, **{n: _value(raw) for n, raw in zip(names, values)}}
            for values, count in ranked[offset : offset + limit]
        )
        page = _paged("rows", items, offset, len(ranked) > offset + limit)
        return page | {"distinct": len(ranked), "packets": packets}

    @mcp.tool(annotations=READ_ONLY)
    async def count_packets(
        file: CaptureFile,
        filters: Annotated[
            Annotated[dict[str, str], Field(min_length=1, max_length=50)]
            | Annotated[list[str], Field(min_length=1, max_length=50)],
            Field(description="Display filters, as a list or as {name: filter}, "
                              "e.g. {'resets': 'tcp.flags.reset == 1', 'dns': 'dns'}."),
        ],
        decode_as: DecodeAs = None,
        keylog_file: KeylogFile = None,
    ) -> dict[str, Any]:
        """How many packets match each of several display filters, in one call.
        Use it to test ideas quickly before listing packets. A wrong filter gets an error of its
        own and does not stop the others.
        """
        path = input_file(file)
        options = {"decode_as": decode_as, "keylog_file": keylog_file}
        named = filters if isinstance(filters, dict) else {text: text for text in filters}

        async def count(name: str, display_filter: str) -> dict[str, Any]:
            answer: dict[str, Any] = {"name": name, "filter": display_filter}
            try:
                answer["packets"] = sum(
                    [len(x) async for x in _whole_file(path, [], display_filter, options)]
                )
            except WiresharkError as error:
                answer["error"] = str(error)
            return answer

        total, *counts = await asyncio.gather(
            _packet_total(path), *(count(name, text) for name, text in named.items())
        )
        if all("error" in item for item in counts):
            raise WiresharkError("\n".join(dict.fromkeys(item["error"] for item in counts)))
        return {"counts": counts, "total_packets": total}

    @mcp.tool(annotations=READ_ONLY)
    async def find_in_packets(
        file: CaptureFile,
        search: Annotated[
            str, Field(min_length=1, max_length=500, description="What to look for.")
        ],
        kind: Annotated[
            Literal["text", "hex", "regex"],
            Field(description="text: exact text in any language. hex: bytes such as 'de ad be ef'. "
                              "regex: Perl style regular expression."),
        ] = "text",
        scope: Annotated[
            Literal["bytes", "payload", "http_body", "info"],
            Field(description="bytes: whole packet. payload: TCP or UDP data. http_body: complete, "
                              "unpacked HTTP content. info: the Info column."),
        ] = "bytes",
        case_sensitive: Annotated[bool, Field(description="Tell upper from lower case.")] = False,
        encoding: Annotated[
            Literal["utf-8", "utf-16-le", "cp1251"],
            Field(description="How the text is stored in the packets. Windows protocols such as "
                              "SMB use utf-16-le. Only for kind 'text' in the bytes of packets."),
        ] = "utf-8",
        display_filter: DisplayFilter = "",
        offset: Offset = 0,
        limit: Limit = 50,
        decode_as: DecodeAs = None,
        keylog_file: KeylogFile = None,
    ) -> dict[str, Any]:
        """Find packets that contain a text, bytes or a regular expression, and list them.
        Text split over two packets, compressed or encrypted is not found with scope 'bytes';
        try 'http_body' or follow_stream. The filter used is returned for other tools.
        """
        path = input_file(file)
        options = {"decode_as": decode_as, "keylog_file": keylog_file}
        test = _search_test(search, kind, case_sensitive, "utf-8" if scope == "info" else encoding)
        found = _both(display_filter, " || ".join(f"{field} {test}" for field in SCOPES[scope]))
        return {"display_filter": found} | await _packet_list(path, found, options, offset, limit)
