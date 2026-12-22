"""Tool groups. Each module has ``register(mcp)`` that adds its tools to the server."""

from . import capture, edit, files, packets, reference, security, stats, streams

MODULES = (reference, files, packets, stats, streams, security, capture, edit)
