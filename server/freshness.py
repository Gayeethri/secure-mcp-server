"""Fresh revocation check for risky tools, using OAuth 2.0 Token Introspection (RFC 7662).

The problem
-----------
`auth.py` validates the JWT locally. That is fast, but a JWT stays valid until
`exp` even if the user signed out or an admin killed the session a minute ago.

The fix
-------
Decide by what the tool does, not by how many calls were made:

  * low-risk tool  -> local validation is enough; it may also reuse a cached
                      exchanged token
  * risky tool     -> ask the authorization server "is this token still active?"
                      right before the tool runs

The server owns the risk list (`TOOL_RISK` in tools.py). Nothing in the request
can change it, so a prompt-injected agent can't talk its way onto the cheap path.
"""

from __future__ import annotations

import httpx

from .auth import AuthError
from .config import Settings


class FreshCheckUnavailable(Exception):
    """We could not get an answer. Risky tools must not run (fail closed). Maps to HTTP 503."""


class RevocationChecker:
    def __init__(self, settings: Settings, http: httpx.Client | None = None):
        self.settings = settings
        self.http = http or httpx.Client(timeout=5)

    def ensure_active(self, token: str) -> None:
        """Return if the token is active right now. The answer is deliberately never cached."""
        if not self.settings.client_secret:
            raise FreshCheckUnavailable("MCP_SERVER_CLIENT_SECRET is not set")
        try:
            r = self.http.post(
                self.settings.introspection_endpoint,
                auth=(self.settings.client_id, self.settings.client_secret),
                data={"token": token, "token_type_hint": "access_token"},
            )
            body = r.json() if r.status_code == 200 else None
        except (httpx.HTTPError, ValueError) as e:
            raise FreshCheckUnavailable("introspection request failed") from e

        if not isinstance(body, dict) or not isinstance(body.get("active"), bool):
            raise FreshCheckUnavailable(f"unusable introspection response (HTTP {r.status_code})")
        if not body["active"]:
            raise AuthError("The access token is no longer active")
