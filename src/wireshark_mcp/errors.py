"""The one error type tools raise on purpose; its text is shown to the AI client."""

from mcp.server.mcpserver.exceptions import ToolError


class WiresharkError(ToolError):
    """A problem the caller can understand and usually fix.

    The SDK hides the text of any other exception from the client, so every
    expected failure must be raised as this type.
    """
