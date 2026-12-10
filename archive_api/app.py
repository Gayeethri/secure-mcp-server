"""A tiny downstream API (week 2): stores archived notes for a user.

It is a separate OAuth resource server with its OWN audience ("archive-api").
It knows nothing about MCP. It only trusts tokens that:
  * were issued by our authorization server,
  * are for "archive-api" (so the MCP server's incoming user token is rejected),
  * carry scope archive:write.

Run:  uvicorn archive_api.app:app --port 9000
"""

from __future__ import annotations

import os
from collections import defaultdict

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from server.auth import AuthError, TokenValidator
from server.config import Settings


def create_archive_app(validator: TokenValidator | None = None) -> Starlette:
    if validator is None:
        issuer = os.getenv("AUTH_ISSUER", Settings.issuer)
        settings = Settings(
            resource_url=os.getenv("ARCHIVE_API_AUDIENCE", "archive-api"),
            issuer=issuer,
            jwks_url=os.getenv("AUTH_JWKS_URL", f"{issuer}/protocol/openid-connect/certs"),
        )
        validator = TokenValidator(settings)

    archive: dict[str, list[str]] = defaultdict(list)

    def authenticate(request: Request, scope: str):
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None, JSONResponse({"error": "unauthorized"}, 401, {"www-authenticate": "Bearer"})
        try:
            principal = validator.validate(token)
        except AuthError as e:
            return None, JSONResponse({"error": e.error, "error_description": e.description}, 401,
                                      {"www-authenticate": f'Bearer error="{e.error}"'})
        if scope not in principal.scopes:
            return None, JSONResponse({"error": "insufficient_scope"}, 403,
                                      {"www-authenticate": f'Bearer error="insufficient_scope", scope="{scope}"'})
        return principal, None

    async def post_archive(request: Request):
        principal, error = authenticate(request, "archive:write")
        if error:
            return error
        notes = (await request.json()).get("notes", [])
        archive[principal.subject].extend(notes)
        # The audit line a downstream team actually wants: WHO (sub) via WHICH service (azp).
        return JSONResponse({
            "archived": len(notes),
            "total_for_user": len(archive[principal.subject]),
            "on_behalf_of": principal.display_name,
            "requested_by": principal.client_id,
        })

    return Starlette(routes=[Route("/archive", post_archive, methods=["POST"])])


# JWKS keys are fetched lazily, so importing this module needs no network.
app = create_archive_app()
