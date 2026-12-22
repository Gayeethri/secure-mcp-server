"""Week 2: calling another API on the user's behalf with OAuth 2.0 Token Exchange (RFC 8693).

The problem
-----------
A tool needs to call a downstream API (here: an "archive" service) *as the user*.
Three tempting shortcuts, all wrong:

  1. Forward the user's token as-is.  ❌ Its audience is the MCP server, so a
     correct downstream API rejects it, and a sloppy one that accepts it lets any
     token for any service be replayed anywhere ("token passthrough", which the
     MCP spec explicitly forbids).
  2. Use a service-account key.  ❌ The downstream API can't tell which user is
     acting, so it can't enforce per-user access or write a useful audit log.
  3. Store the user's password / long-lived key.  ❌ Obviously.

The fix
-------
Trade the user's token for a *new* token that is:
  * for the downstream API only           (audience = archive-api)
  * for the one permission needed         (scope    = archive:write)
  * still about the same user             (sub      = the user)
  * clearly obtained by this server       (azp      = mcp-server)
  * short-lived

The authorization server decides whether the exchange is allowed, so policy
lives in one place instead of in every service.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

import httpx

from .config import Settings

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class TokenExchangeError(Exception):
    pass


@dataclass
class _Cached:
    token: str
    expires_at: float


class TokenExchanger:
    def __init__(self, settings: Settings, http: httpx.Client | None = None):
        self.settings = settings
        self.http = http or httpx.Client(timeout=10)
        self._cache: dict[str, _Cached] = {}

    def exchange(self, subject_token: str, audience: str, scope: str, *, fresh: bool = False) -> str:
        """Return an access token for `audience`, acting as the subject_token's user.

        `fresh=True` drops any cached token first, so the authorization server
        re-applies its policy. Risky tools use it; low-risk tools may ride the cache.
        """
        # Cache per (user token, audience, scope) so repeated tool calls don't hammer the AS.
        # Keyed by a hash: never keep raw tokens as dict keys in memory dumps / logs.
        key = hashlib.sha256(f"{subject_token}|{audience}|{scope}".encode()).hexdigest()
        if fresh:
            self._cache.pop(key, None)
        cached = self._cache.get(key)
        if cached and cached.expires_at - 30 > time.time():
            return cached.token

        if not self.settings.client_secret:
            raise TokenExchangeError("MCP_SERVER_CLIENT_SECRET is not set; token exchange is disabled")

        r = self.http.post(
            self.settings.token_endpoint,
            auth=(self.settings.client_id, self.settings.client_secret),  # the MCP server authenticates itself
            data={
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": subject_token,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "requested_token_type": ACCESS_TOKEN_TYPE,
                "audience": audience,
                "scope": scope,
            },
        )
        if r.status_code != 200:
            # Don't echo the AS response body to the agent: it can contain internal details.
            raise TokenExchangeError(f"token exchange refused by authorization server (HTTP {r.status_code})")

        body = r.json()
        token = body["access_token"]
        self._cache[key] = _Cached(token, time.time() + int(body.get("expires_in", 60)))
        return token
