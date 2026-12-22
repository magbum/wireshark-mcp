"""Pieces shared by all tool modules."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any

from mcp.types import ToolAnnotations
from pydantic import Field

from . import runner
from .errors import WiresharkError
from .paths import input_file, keylog_path

# Hints for the client about what a tool may do.
READ_ONLY = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=False)
WRITES_FILE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
LIVE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)

# Parameter types used by many tools, so that every tool describes them the same way.
CaptureFile = Annotated[str, Field(description="Path of the capture file (pcap, pcapng, .gz ...).")]
DisplayFilter = Annotated[
    str,
    Field(description="Wireshark display filter, e.g. 'tcp.port == 443 && ip.addr == 10.0.0.1'."),
]
DecodeAs = Annotated[
    list[str] | None,
    Field(description="Decode-as rules in tshark form, e.g. ['tcp.port==8888,http']."),
]
KeylogFile = Annotated[
    str | None,
    Field(description="TLS key log file (SSLKEYLOGFILE format) used to decrypt TLS and QUIC."),
]
OutputPath = Annotated[
    str | None,
    Field(description="Where to write. Leave empty for a new file in the server's work folder."),
]
Overwrite = Annotated[bool, Field(description="Replace the output file if it exists.")]
Offset = Annotated[int, Field(ge=0, description="How many matching items to skip (paging).")]

MAX_TEXT = 60_000
SEP = "\x1f"  # between several values of one field; not used in ordinary text
_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}

# tshark knows only the _ws.col.* fields of the columns in the user's profile, so set them here.
COLUMNS = (
    'gui.column.format:"number","%m","cls_time","%t","def_src","%s","def_dst","%d",'
    '"protocol","%p","packet_length","%L","info","%i"'
)


def read_args(
    file: str | Path,
    display_filter: str = "",
    *,
    decode_as: Sequence[str] | None = None,
    keylog_file: str | None = None,
    two_pass: bool = False,
    resolve_names: bool = False,
) -> list[str]:
    """tshark arguments that open ``file``. Always start a tshark command with these.

    Name resolution is off by default: it is slow and may send DNS queries.
    """
    path = file if isinstance(file, Path) else input_file(file)
    args = ["-r", str(path)]
    if not resolve_names:
        args.append("-n")
    if two_pass:
        args.append("-2")
    for rule in decode_as or []:
        if "," not in rule or "==" not in rule:
            raise WiresharkError(
                f"Bad decode-as rule {rule!r}. Expected a form such as 'tcp.port==8888,http'."
            )
        args += ["-d", rule]
    if keylog_file:
        args += ["-o", f"tls.keylog_file:{keylog_path(keylog_file)}"]
    if display_filter.strip():
        args += ["-Y", display_filter.strip()]
    return args


def unescape(value: str) -> str:
    """Undo the escaping of tshark's -T fields output."""
    return re.sub(r"\\([abfnrtv\\])", lambda m: _ESCAPES[m[1]], value) if "\\" in value else value


def stat_filter(display_filter: str) -> str:
    """The ``,filter`` suffix that most ``-z`` statistics accept."""
    return f",{display_filter.strip()}" if display_filter.strip() else ""


async def field_rows(
    file: str | Path,
    fields: Sequence[str],
    display_filter: str = "",
    *,
    offset: int = 0,
    limit: int = 100,
    first_only: bool = False,
    **options: Any,
) -> tuple[list[dict[str, str]], bool]:
    """Chosen fields of matching packets as dicts, plus "more rows exist".

    Repeated fields in one packet are joined with SEP unless ``first_only``.
    """
    args = read_args(file, display_filter, **options)
    args += ["-o", COLUMNS, "-T", "fields", "-E", "separator=/t", "-E", f"aggregator={SEP}"]
    if first_only:
        args += ["-E", "occurrence=f"]
    for name in fields:
        args += ["-e", name]
    page = await runner.run_lines("tshark", args, offset=offset, limit=limit)
    rows = []
    for line in page.lines:
        values = [unescape(v) for v in line.split("\t")]
        values += [""] * (len(fields) - len(values))
        rows.append(dict(zip(fields, values)))
    return rows, page.more


def clip(text: str, max_chars: int = MAX_TEXT) -> tuple[str, bool]:
    """Cut long text for the client; the flag says whether something was cut."""
    if len(text) <= max_chars:
        return text, False
    cut = text.rfind("\n", 0, max_chars)
    return text[: cut if cut > max_chars // 2 else max_chars], True


def number(text: str) -> int | float | str | None:
    """'12' -> 12, '1.5' -> 1.5, '' -> None, anything else unchanged."""
    text = text.strip()
    if not text:
        return None
    for kind in (int, float):
        try:
            return kind(text)
        except ValueError:
            pass
    return text
