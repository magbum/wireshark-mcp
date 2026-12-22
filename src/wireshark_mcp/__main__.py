"""Command line entry point: ``wireshark-mcp`` or ``python -m wireshark_mcp``."""

from __future__ import annotations

import argparse
import sys

if sys.platform == "win32":
    # platform.uname() asks the WMI service, and waits forever when that service is stuck.
    # Without this module Python falls back to a direct system call.
    sys.modules.setdefault("_wmi", None)  # type: ignore[arg-type]


def check() -> int:
    import asyncio
    import json

    from .config import has_tool
    from .tools.reference import status

    print(json.dumps(asyncio.run(status()), indent=2))
    return 0 if has_tool("tshark") else 1


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="wireshark-mcp", description="MCP server for Wireshark (tshark)."
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="stdio for desktop clients (default), http for clients that connect by URL",
    )
    parser.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 for http (default: %(default)s)")
    parser.add_argument(
        "--check", action="store_true", help="show whether Wireshark is usable, then exit"
    )
    args = parser.parse_args()

    if args.check:
        sys.exit(check())

    from .server import create_server

    server = create_server()
    if args.transport == "http":
        # Only this computer: there is no login, and the tools read files and record traffic.
        server.run("streamable-http", host="127.0.0.1", port=args.port)
        return
    try:
        server.run("stdio")
    except* OSError:
        pass  # the client closed its end; there is nobody left to tell


if __name__ == "__main__":
    main()
