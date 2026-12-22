"""The MCP tools this server exposes, and the scope each one needs.

The tools are deliberately simple (an in-memory notes store) so the
interesting part stays visible: every tool declares the scope it needs, and
the auth middleware enforces it before the tool ever runs.
"""

from __future__ import annotations

from collections import defaultdict
from contextvars import ContextVar
from enum import Enum

import httpx
from mcp.server.mcpserver import MCPServer

from . import rag
from .auth import Principal
from .config import Settings
from .token_exchange import TokenExchangeError, TokenExchanger

# Set by the auth middleware for the duration of each request.
current_principal: ContextVar[Principal | None] = ContextVar("current_principal", default=None)

# Least privilege: one scope per capability, checked per tool call.
TOOL_SCOPES: dict[str, set[str]] = {
    "whoami": set(),
    "list_notes": {"notes:read"},
    "add_note": {"notes:write"},
    "export_notes": {"notes:read", "notes:export"},  # week 2
    "search_docs": {"docs:read"},                     # week 3
}


class Risk(Enum):
    LOW = "low"  # local token validation and cached exchanged tokens are fine
    HIGH = "high"  # writes, spends, or touches sensitive data: re-check right before it runs


# Decided here, by the server. Never read from the request, so the agent has no say in it.
TOOL_RISK: dict[str, Risk] = {
    "whoami": Risk.LOW,
    "list_notes": Risk.LOW,
    "add_note": Risk.HIGH,  # writes
    "export_notes": Risk.HIGH,  # writes to another service
    "search_docs": Risk.HIGH,  # only reads, but can return confidential HR documents
}


def needs_fresh_check(tool: object) -> bool:
    """Tools missing from TOOL_RISK count as risky: fail closed, not open."""
    return not isinstance(tool, str) or TOOL_RISK.get(tool, Risk.HIGH) is not Risk.LOW


def _require_principal() -> Principal:
    principal = current_principal.get()
    if principal is None:  # defence in depth: the middleware should make this impossible
        raise PermissionError("unauthenticated")
    return principal


def build_mcp_server(
    settings: Settings | None = None,
    exchanger: TokenExchanger | None = None,
    http: httpx.Client | None = None,
) -> MCPServer:
    settings = settings or Settings()
    exchanger = exchanger or TokenExchanger(settings)
    http = http or httpx.Client(timeout=10)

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

    @mcp.tool()
    def export_notes() -> str:
        """Copy the caller's notes to the archive service, acting as the caller.

        Week 2: uses OAuth Token Exchange (RFC 8693) to get a token that is valid
        ONLY for the archive API and ONLY for archive:write. Requires notes:export.
        """
        p = _require_principal()
        try:
            archive_token = exchanger.exchange(
                subject_token=p.raw_token, audience=settings.archive_audience, scope="archive:write",
                fresh=needs_fresh_check("export_notes"),
            )
        except TokenExchangeError as e:
            return f"export failed: {e}"
        r = http.post(settings.archive_api_url, json={"notes": notes[p.subject]},
                      headers={"Authorization": f"Bearer {archive_token}"})
        if r.status_code != 200:
            return f"export failed: archive API returned HTTP {r.status_code}"
        body = r.json()
        return (f"archived {body['archived']} note(s) for {body['on_behalf_of']} "
                f"(requested by {body['requested_by']})")

    @mcp.tool()
    def search_docs(query: str) -> list[dict]:
        """Search company documents. Only returns documents the caller is allowed to read. Requires docs:read.

        Week 3: identity comes from the token, and permissions are applied BEFORE ranking.
        """
        p = _require_principal()
        username = p.claims.get("preferred_username")
        if not username:
            return []  # no stable identity -> no documents (fail closed)
        return rag.search(username, query)

    return mcp

