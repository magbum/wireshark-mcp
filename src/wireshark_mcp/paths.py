"""Checks on file paths that come from the client."""

from __future__ import annotations

import gzip
import ntpath
import os
import re
import sys
import time
import uuid
import zlib
from pathlib import Path

from .config import settings, wireshark_dirs
from .errors import WiresharkError


WINDOWS = sys.platform == "win32"
CAPTURE_SUFFIXES = {
    ".pcap", ".pcapng", ".cap", ".ntar", ".snoop", ".trc", ".enc", ".tr1", ".k12", ".txt",
}  # fmt: skip
# Wireshark also opens keys and documents as if they were captures.
_DOCUMENTS = (b"%PDF", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"\x30\x82")
_KEYLOG_LINE = re.compile(rb"^\s*(CLIENT_|SERVER_|EXPORTER_|EARLY_|ECH_|QUIC_|RSA )[\w ]*\S", re.M)


def _check_raw(raw: str) -> None:
    """Checks on the text alone, before any file system call.

    Merely looking at \\\\server\\share makes Windows log in to that server with the user's
    account, so network paths are refused unless the user has allowed their folder.
    """
    if not raw or not raw.strip():
        raise WiresharkError("The file path is empty.")
    if "\0" in raw:
        raise WiresharkError("The file path contains a null character.")
    if not WINDOWS:
        return
    path = ntpath.normcase(ntpath.normpath(raw.strip().strip('"')))
    if path.startswith(("\\\\", "\\??\\")):
        roots = [ntpath.normcase(str(r)) for r in (*settings().allowed_dirs, settings().work_dir)]
        if not any(r.startswith("\\\\") and (path + "\\").startswith(r.rstrip("\\") + "\\") for r in roots):
            raise WiresharkError(
                "Network and device paths are not allowed. Copy the file to a local folder, use a "
                "mapped drive, or add the network folder to WIRESHARK_MCP_ALLOWED_DIRS."
            )
    elif ":" in path[:1] + path[2:]:
        raise WiresharkError("The path contains ':' in a place where Windows does not allow it.")


def _check_allowed(path: Path) -> Path:
    if WINDOWS and str(path).startswith(("\\\\.\\", "\\\\?\\")):
        raise WiresharkError(f"{path.name} is a device, not a file.")
    cfg = settings()
    if cfg.allowed_dirs:
        roots = (*cfg.allowed_dirs, cfg.work_dir)
        if not any(path == r or path.is_relative_to(r) for r in roots):
            raise WiresharkError(
                f"{path} is outside the allowed folders: {', '.join(map(str, roots))}."
            )
    return path


def _resolve(raw: str) -> Path:
    _check_raw(raw)
    path = Path(raw.strip().strip('"')).expanduser()
    if not path.is_absolute():
        in_work = settings().work_dir / path
        path = in_work if in_work.exists() or not path.exists() else path
    return _check_allowed(path.resolve())


def _existing_file(raw: str) -> Path:
    path = _resolve(raw)
    if path.is_dir():
        raise WiresharkError(f"{path} is a folder, not a file.")
    if not path.is_file():
        raise WiresharkError(
            f"File not found: {path}. Give the full path, or see list_capture_files."
        )
    return path


def _head(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as file:
            packed = file.read(2) == b"\x1f\x8b"
        with gzip.open(path) if packed else path.open("rb") as file:
            return file.read(size)
    except (EOFError, gzip.BadGzipFile, zlib.error):
        return b""  # damaged; tshark explains it better
    except OSError as error:
        raise WiresharkError(f"{path} cannot be read: {error.strerror or error}") from None


def input_file(raw: str) -> Path:
    """An existing capture file. Relative names are looked up in the work folder first."""
    path = _existing_file(raw)
    head = _head(path, 4096)
    other = head.startswith(_DOCUMENTS)
    if not other and b"\0" not in head:
        text = _head(path, 1024 * 1024)
        start = text.removeprefix(b"\xef\xbb\xbf").lstrip()[:1]
        other = start in (b"{", b"[", b"<") or b"-----BEGIN " in text
    if other:
        raise WiresharkError(f"{path.name} is not a capture file.")
    return path


def keylog_path(raw: str) -> Path:
    """An existing TLS key log file."""
    path = _existing_file(raw)
    if not _KEYLOG_LINE.search(_head(path, 1024 * 1024)):
        raise WiresharkError(
            f"{path.name} holds no TLS keys. Expected lines such as 'CLIENT_RANDOM <hex> <hex>', "
            "as browsers write them when SSLKEYLOGFILE is set."
        )
    return path


def input_dir(raw: str) -> Path:
    path = _resolve(raw)
    if not path.is_dir():
        raise WiresharkError(f"Folder not found: {path}")
    return path


def _check_not_wireshark(path: Path) -> Path:
    """Wireshark runs scripts from its own folders, so nothing may be written there."""
    home = Path.home()
    folders = [home / ".config/wireshark", home / ".wireshark", home / ".local/lib/wireshark"]
    if os.environ.get("APPDATA"):
        folders.append(Path(os.environ["APPDATA"]) / "Wireshark")
    for name in ("CONFIG", "PLUGIN", "DATA", "EXTCAP"):
        if os.environ.get(f"WIRESHARK_{name}_DIR"):
            folders.append(Path(os.environ[f"WIRESHARK_{name}_DIR"]))
    folders += map(Path, wireshark_dirs())
    for folder in folders:
        root = folder.resolve()
        if path == root or path.is_relative_to(root):
            raise WiresharkError(f"Writing into Wireshark's own folder {root} is not allowed.")
    return path


def unique_name(stem: str, suffix: str) -> str:
    safe = re.sub(r"[^\w.-]+", "_", stem).strip("._") or "file"
    return f"{safe[:60]}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}{suffix}"


def output_file(raw: str | None, stem: str, suffix: str, overwrite: bool = False) -> Path:
    """Where to write a capture. Without ``raw`` a fresh name in the work folder is used."""
    if raw:
        path = _resolve(raw)
        if path.is_dir():
            path = path / unique_name(stem, suffix)
        elif not path.suffix:
            path = path.with_name(path.name + suffix)
        kind = Path(path.stem).suffix if path.suffix.lower() == ".gz" else path.suffix
        # Keeps programs, scripts and documents from being made or replaced.
        if kind.lower() not in CAPTURE_SUFFIXES:
            raise WiresharkError(
                f"{path.name} does not end like a capture file. Use .pcapng, .pcap or .cap."
            )
        if path.exists() and not overwrite:
            raise WiresharkError(f"{path} already exists. Pass overwrite=true to replace it.")
        _check_not_wireshark(path)
    else:
        path = settings().work_dir / unique_name(stem, suffix)
    _make_dir(path.parent)
    return path


def output_dir(raw: str | None, stem: str, empty: bool = False) -> Path:
    """Folder to write into; created when missing. ``empty``: refuse one that has files."""
    path = _check_not_wireshark(_resolve(raw)) if raw else settings().work_dir / unique_name(stem, "")
    if path.exists() and not path.is_dir():
        raise WiresharkError(f"{path} is a file, not a folder.")
    _make_dir(path)
    if empty and any(path.iterdir()):
        raise WiresharkError(f"{path} already has files. Give a new or empty folder.")
    return path


def _make_dir(path: Path) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise WiresharkError(f"Cannot create {path}: {error.strerror or error}") from None


def not_same_file(source: Path, target: Path) -> None:
    if source == target or (target.exists() and source.samefile(target)):
        raise WiresharkError("The output file must differ from the input file.")
