"""Settings, read once from environment variables, and discovery of Wireshark."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .errors import WiresharkError


def _int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        raise WiresharkError(f"{name} must be a whole number, got {raw!r}.") from None


@dataclass(frozen=True)
class Settings:
    # Folder with tshark; empty means "find it".
    wireshark_dir: str = field(default_factory=lambda: os.environ.get("WIRESHARK_DIR", "").strip())
    # Where captures, exports and edited files go when the caller names no path.
    work_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("WIRESHARK_MCP_WORK_DIR", "").strip()
            or Path(tempfile.gettempdir()) / "wireshark-mcp"
        ).expanduser().resolve()
    )
    # When set (os.pathsep separated), files outside these folders and work_dir are refused.
    allowed_dirs: tuple[Path, ...] = field(
        default_factory=lambda: tuple(
            Path(p.strip()).expanduser().resolve()
            for p in os.environ.get("WIRESHARK_MCP_ALLOWED_DIRS", "").split(os.pathsep)
            if p.strip()
        )
    )
    timeout: int = field(default_factory=lambda: _int("WIRESHARK_MCP_TIMEOUT", 120))
    max_output_bytes: int = field(
        default_factory=lambda: _int("WIRESHARK_MCP_MAX_OUTPUT_MB", 64) * 1024 * 1024
    )
    max_processes: int = field(default_factory=lambda: _int("WIRESHARK_MCP_MAX_PROCESSES", 4))
    max_capture_seconds: int = field(
        default_factory=lambda: _int("WIRESHARK_MCP_MAX_CAPTURE_SECONDS", 3600)
    )
    # Most that export_objects may write in one call.
    max_export_bytes: int = field(
        default_factory=lambda: _int("WIRESHARK_MCP_MAX_EXPORT_MB", 512) * 1024 * 1024
    )
    # Names of tool modules to offer; empty means all. Some clients accept only few tools.
    tool_groups: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            os.environ.get("WIRESHARK_MCP_TOOLS", "").replace(",", " ").lower().split()
        )
    )
    allow_capture: bool = field(
        default_factory=lambda: os.environ.get("WIRESHARK_MCP_ALLOW_CAPTURE", "1").strip().lower()
        not in ("0", "false", "no", "off")
    )


@lru_cache(maxsize=1)
def settings() -> Settings:
    return Settings()


def _registry_dirs() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    found: list[str] = []
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Wireshark"
    for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(root, base, 0, winreg.KEY_READ | view) as key:
                    found.append(str(winreg.QueryValueEx(key, "InstallLocation")[0]).strip('"'))
            except OSError:
                pass
    return found


@lru_cache(maxsize=1)
def wireshark_dirs() -> tuple[str, ...]:
    """Folders that may hold the Wireshark tools, best guess first."""
    dirs = [settings().wireshark_dir] if settings().wireshark_dir else []
    on_path = shutil.which("tshark")
    if on_path:
        dirs.append(str(Path(on_path).parent))
    dirs += _registry_dirs()
    if sys.platform == "win32":
        for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
            if os.environ.get(var):
                dirs.append(str(Path(os.environ[var]) / "Wireshark"))
    elif sys.platform == "darwin":
        dirs += ["/Applications/Wireshark.app/Contents/MacOS", "/opt/homebrew/bin", "/usr/local/bin"]
    else:
        dirs += ["/usr/bin", "/usr/local/bin", "/usr/sbin", "/snap/bin"]
    return tuple(dict.fromkeys(d for d in dirs if d))


@lru_cache(maxsize=None)
def _find(name: str) -> str | None:
    exe = f"{name}.exe" if sys.platform == "win32" else name
    for folder in wireshark_dirs():
        candidate = Path(folder) / exe
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name)


def tool_path(name: str) -> str:
    """Full path of a Wireshark program such as ``tshark`` or ``editcap``."""
    path = _find(name)
    if path is None:
        raise WiresharkError(
            f"{name} was not found. Install Wireshark with its command line tools "
            "(https://www.wireshark.org/download.html), or set WIRESHARK_DIR to its folder."
        )
    return path


def has_tool(name: str) -> bool:
    return _find(name) is not None
