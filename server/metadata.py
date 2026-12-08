"""OAuth 2.0 Protected Resource Metadata (RFC 9728).

This JSON document is how an MCP client, holding nothing but the server URL,
discovers which authorization server to talk to and which scopes to ask for.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .config import Settings


def metadata_path(resource_url: str) -> str:
    """RFC 9728 §3.1: insert the well-known segment before the resource's path.

    https://mcp.example.com/mcp -> /.well-known/oauth-protected-resource/mcp
    """
    path = urlsplit(resource_url).path.rstrip("/")
    return "/.well-known/oauth-protected-resource" + path


def metadata_url(resource_url: str) -> str:
    parts = urlsplit(resource_url)
    return f"{parts.scheme}://{parts.netloc}{metadata_path(resource_url)}"


def protected_resource_metadata(settings: Settings) -> dict:
    return {
        "resource": settings.resource_url,
        "authorization_servers": [settings.issuer],
        "scopes_supported": list(settings.base_scopes),
        "bearer_methods_supported": ["header"],
        "resource_name": "secure-mcp-server (notes demo)",
        "resource_documentation": "https://github.com/Gayeethri/secure-mcp-server",
    }
