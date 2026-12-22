"""Settings for the MCP server, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    # The canonical URI of this MCP server (RFC 8707 / RFC 9728).
    # Access tokens MUST carry this value in their `aud` claim.
    resource_url: str = "http://localhost:8000/mcp"

    # The authorization server that issues tokens for this resource.
    # This is the `iss` claim we expect, and it is advertised to clients
    # in the Protected Resource Metadata document.
    issuer: str = "http://localhost:8080/realms/mcp-demo"

    # Where to fetch the signing keys. Inside docker-compose this differs from
    # the issuer because the server reaches Keycloak by its service name.
    jwks_url: str = "http://localhost:8080/realms/mcp-demo/protocol/openid-connect/certs"

    # Scopes a client needs for basic use. Advertised in the 401 challenge and
    # in `scopes_supported`. More scopes are requested later via step-up.
    base_scopes: tuple[str, ...] = ("notes:read",)
    all_scopes: tuple[str, ...] = ("notes:read", "notes:write", "notes:export", "docs:read")

    # Allowed clock skew when checking exp / nbf / iat.
    leeway_seconds: int = 30

    allowed_algorithms: tuple[str, ...] = field(default=("RS256", "ES256"))

    # --- Week 2: calling a downstream API on the user's behalf (RFC 8693) ---
    # The MCP server is itself a confidential OAuth client of the authorization server.
    token_endpoint: str = "http://localhost:8080/realms/mcp-demo/protocol/openid-connect/token"
    # Asked "is this token still active?" right before a risky tool runs (RFC 7662).
    introspection_endpoint: str = "http://localhost:8080/realms/mcp-demo/protocol/openid-connect/token/introspect"
    client_id: str = "mcp-server"
    client_secret: str = ""  # from env only; never commit a real one
    archive_api_url: str = "http://localhost:9000/archive"
    archive_audience: str = "archive-api"

    @classmethod
    def from_env(cls) -> Settings:
        issuer = os.getenv("AUTH_ISSUER", cls.issuer)
        token_endpoint = os.getenv("AUTH_TOKEN_ENDPOINT", f"{issuer}/protocol/openid-connect/token")
        return cls(
            resource_url=os.getenv("MCP_RESOURCE_URL", cls.resource_url).rstrip("/"),
            issuer=issuer,
            jwks_url=os.getenv("AUTH_JWKS_URL", f"{issuer}/protocol/openid-connect/certs"),
            token_endpoint=token_endpoint,
            introspection_endpoint=os.getenv("AUTH_INTROSPECTION_ENDPOINT", f"{token_endpoint}/introspect"),
            client_id=os.getenv("MCP_SERVER_CLIENT_ID", cls.client_id),
            client_secret=os.getenv("MCP_SERVER_CLIENT_SECRET", ""),
            archive_api_url=os.getenv("ARCHIVE_API_URL", cls.archive_api_url),
            archive_audience=os.getenv("ARCHIVE_API_AUDIENCE", cls.archive_audience),
        )
