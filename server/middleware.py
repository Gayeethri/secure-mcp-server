"""ASGI middleware that turns the MCP endpoint into an OAuth 2.1 resource server.

Request flow:

  GET /.well-known/oauth-protected-resource/mcp  -> serve RFC 9728 metadata (public)
  POST /mcp with no / bad token                  -> 401 + WWW-Authenticate (tells client where to log in)
  POST /mcp tools/call without the tool's scope  -> 403 insufficient_scope (step-up)
  POST /mcp tools/call of a risky tool           -> ask the authorization server if the token is still
                                                    active: 401 if revoked, 503 if it can't tell us
  POST /mcp with a good token                    -> pass through to the MCP server
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from .auth import AuthError, TokenValidator
from .config import Settings
from .freshness import FreshCheckUnavailable, RevocationChecker
from .metadata import metadata_path, metadata_url, protected_resource_metadata
from .tools import TOOL_SCOPES, current_principal, needs_fresh_check

logger = logging.getLogger(__name__)

ASGIApp = Callable[[dict, Callable[[], Awaitable[dict]], Callable[[dict], Awaitable[None]]], Awaitable[None]]


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class OAuthResourceServerMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings, validator: TokenValidator,
                 revocation: RevocationChecker, mcp_path: str = "/mcp"):
        self.app = app
        self.settings = settings
        self.validator = validator
        self.revocation = revocation
        self.mcp_path = mcp_path.rstrip("/")
        self.prm_path = metadata_path(settings.resource_url)
        self.prm_url = metadata_url(settings.resource_url)

    async def __call__(self, scope: dict, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)  # lifespan etc.
            return

        path = scope["path"].rstrip("/") or "/"

        if path in (self.prm_path, "/.well-known/oauth-protected-resource") and scope["method"] in ("GET", "HEAD"):
            await self._json(send, 200, protected_resource_metadata(self.settings))
            return

        if path != self.mcp_path:
            await self.app(scope, receive, send)
            return

        # --- 1. Authenticate -------------------------------------------------
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        if b"access_token=" in scope.get("query_string", b""):
            # Spec: tokens MUST NOT be sent in the URI query string (they leak into logs).
            await self._unauthorized(send, "invalid_request", "Send the token in the Authorization header")
            return

        auth = headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            await self._unauthorized(send, None, None)
            return

        try:
            principal = self.validator.validate(token.strip())
        except AuthError as e:
            await self._unauthorized(send, e.error, e.description)
            return

        # --- 2. Authorize: per-tool scope check --------------------------------
        body = await self._read_body(receive)
        tools = self._called_tools(body)
        required = self._required_scopes(tools)
        if not principal.has_scopes(required):
            await self._forbidden(send, required)
            return

        # --- 3. Risky tool? Check for revocation right before it runs -----------
        if any(needs_fresh_check(name) for name in tools):
            try:
                # The HTTP client is synchronous, so keep it off the event loop.
                await asyncio.to_thread(self.revocation.ensure_active, principal.raw_token)
            except AuthError as e:
                await self._unauthorized(send, e.error, e.description)
                return
            except FreshCheckUnavailable as e:
                logger.warning("risky tool blocked, fresh token check unavailable: %s", e)
                await self._json(send, 503, {
                    "error": "temporarily_unavailable",
                    "error_description": "Could not confirm the access token is still active; the tool was not run",
                })
                return

        # --- 4. Hand off to the MCP server with the caller's identity ----------
        token_ctx = current_principal.set(principal)
        try:
            await self.app(scope, self._replay(body, receive), send)
        finally:
            current_principal.reset(token_ctx)

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _called_tools(body: bytes) -> list[Any]:
        """Names of the tools this JSON-RPC message calls (several for batches)."""
        try:
            msg: Any = json.loads(body or b"null")
        except ValueError:
            return []  # let the MCP server return its own parse error
        messages = msg if isinstance(msg, list) else [msg]
        return [(m.get("params") or {}).get("name")
                for m in messages if isinstance(m, dict) and m.get("method") == "tools/call"]

    def _required_scopes(self, tools: list[Any]) -> set[str]:
        """Find which scopes these tool calls need (union for batches)."""
        required: set[str] = set()
        for name in tools:
            # Unknown tools need every scope: fail closed, not open.
            required |= TOOL_SCOPES.get(name, set(self.settings.all_scopes))
        return required

    @staticmethod
    async def _read_body(receive) -> bytes:
        chunks = []
        while True:
            message = await receive()
            if message["type"] == "http.request":
                chunks.append(message.get("body", b""))
                if not message.get("more_body"):
                    break
            elif message["type"] == "http.disconnect":
                break
        return b"".join(chunks)

    @staticmethod
    def _replay(body: bytes, receive):
        sent = False

        async def _receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        return _receive

    def _challenge(self, error: str | None, description: str | None, scopes) -> str:
        parts = [f"resource_metadata={_quote(self.prm_url)}", f"scope={_quote(' '.join(sorted(scopes)))}"]
        if error:
            parts.insert(0, f"error={_quote(error)}")
        if description:
            parts.append(f"error_description={_quote(description)}")
        return "Bearer " + ", ".join(parts)

    async def _unauthorized(self, send, error: str | None, description: str | None) -> None:
        status = 400 if error == "invalid_request" else 401
        await self._json(
            send,
            status,
            {"error": error or "unauthorized", "error_description": description or "Authorization required"},
            {"www-authenticate": self._challenge(error, description, self.settings.base_scopes)},
        )

    async def _forbidden(self, send, required: set[str]) -> None:
        desc = f"This operation needs scope: {' '.join(sorted(required))}"
        await self._json(
            send,
            403,
            {"error": "insufficient_scope", "error_description": desc},
            {"www-authenticate": self._challenge("insufficient_scope", desc, required)},
        )

    @staticmethod
    async def _json(send, status: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                   (b"cache-control", b"no-store")]
        for k, v in (extra_headers or {}).items():
            headers.append((k.encode(), v.encode()))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})
