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
    all_scopes: tuple[str, ...] = ("notes:read", "notes:write")

    # Allowed clock skew when checking exp / nbf / iat.
    leeway_seconds: int = 30

    allowed_algorithms: tuple[str, ...] = field(default=("RS256", "ES256"))

    @classmethod
    def from_env(cls) -> Settings:
        issuer = os.getenv("AUTH_ISSUER", cls.issuer)
        return cls(
            resource_url=os.getenv("MCP_RESOURCE_URL", cls.resource_url).rstrip("/"),
            issuer=issuer,
            jwks_url=os.getenv("AUTH_JWKS_URL", f"{issuer}/protocol/openid-connect/certs"),
        )
