"""The MCP tools this server exposes, and the scope each one needs.

The tools are deliberately simple (an in-memory notes store) so the
interesting part stays visible: every tool declares the scope it needs, and
the auth middleware enforces it before the tool ever runs.
"""

from __future__ import annotations

from collections import defaultdict
from contextvars import ContextVar

from mcp.server.mcpserver import MCPServer

from .auth import Principal

# Set by the auth middleware for the duration of each request.
current_principal: ContextVar[Principal | None] = ContextVar("current_principal", default=None)

# Least privilege: one scope per capability, checked per tool call.
TOOL_SCOPES: dict[str, set[str]] = {
    "whoami": set(),
    "list_notes": {"notes:read"},
    "add_note": {"notes:write"},
}


def _require_principal() -> Principal:
    principal = current_principal.get()
    if principal is None:  # defence in depth: the middleware should make this impossible
        raise PermissionError("unauthenticated")
    return principal


def build_mcp_server() -> MCPServer:
    mcp = MCPServer(
        name="secure-mcp-server",
        instructions="A notes server protected by OAuth 2.1. Each user only sees their own notes.",
    )

    # Notes are kept per user (token `sub`), so one user can never read another's.
    notes: dict[str, list[str]] = defaultdict(list)

    @mcp.tool()
    def whoami() -> str:
        """Return the identity and scopes from the caller's access token."""
        p = _require_principal()
        return f"user={p.display_name} client={p.client_id} scopes={' '.join(sorted(p.scopes))}"

    @mcp.tool()
    def list_notes() -> list[str]:
        """List the caller's notes. Requires scope notes:read."""
        return list(notes[_require_principal().subject])

    @mcp.tool()
    def add_note(text: str) -> str:
        """Add a note for the caller. Requires scope notes:write."""
        p = _require_principal()
        notes[p.subject].append(text)
        return f"saved note #{len(notes[p.subject])}"

    return mcp
