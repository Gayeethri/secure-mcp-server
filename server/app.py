"""Builds the ASGI app: MCP server (streamable HTTP) wrapped in OAuth middleware.

Run locally:  uvicorn server.app:app --port 8000
"""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx
from mcp.server.transport_security import TransportSecuritySettings

from .auth import TokenValidator
from .config import Settings
from .freshness import RevocationChecker
from .middleware import OAuthResourceServerMiddleware
from .token_exchange import TokenExchanger
from .tools import build_mcp_server


def create_app(
    settings: Settings | None = None,
    validator: TokenValidator | None = None,
    exchanger: TokenExchanger | None = None,
    http: httpx.Client | None = None,
    revocation: RevocationChecker | None = None,
):
    settings = settings or Settings.from_env()
    validator = validator or TokenValidator(settings)
    revocation = revocation or RevocationChecker(settings)

    host = urlsplit(settings.resource_url).netloc
    mcp_app = build_mcp_server(settings, exchanger, http).streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,  # no server-side sessions: every request carries its own token
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[host, "localhost:*", "127.0.0.1:*"],
        ),
    )
    return OAuthResourceServerMiddleware(mcp_app, settings, validator, revocation)


# PyJWKClient fetches keys lazily, so importing this module needs no network.
app = create_app()
