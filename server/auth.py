"""Access-token validation for the MCP server (the OAuth 2.1 resource server).

Every check here maps to a MUST in the MCP authorization spec:
  * signature is valid and made by the authorization server's key   (OAuth 2.1 §5.2)
  * `iss` is the authorization server we trust                       (OAuth 2.1 §5.2)
  * `aud` contains THIS server's canonical URI                       (RFC 8707 §2)
  * token is not expired / not used before `nbf`                     (RFC 7519)

The audience check is the one most often skipped, and it is the one that stops
a token minted for some other API from being replayed against this server
(the "confused deputy" / token passthrough problem).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import jwt

from .config import Settings


class AuthError(Exception):
    """Raised when a token is missing or invalid. Maps to HTTP 401."""

    def __init__(self, description: str, error: str = "invalid_token"):
        super().__init__(description)
        self.error = error
        self.description = description


@dataclass(frozen=True)
class Principal:
    """Who is calling, and what they're allowed to do."""

    subject: str
    client_id: str | None
    scopes: frozenset[str]
    claims: dict[str, Any] = field(repr=False, compare=False)
    # The original bearer token. Only used as the subject_token in token exchange
    # (week 2); never logged, never forwarded as-is to another API.
    raw_token: str = field(default="", repr=False, compare=False)

    @property
    def display_name(self) -> str:
        return self.claims.get("preferred_username") or self.subject

    def has_scopes(self, required: set[str] | frozenset[str]) -> bool:
        return set(required) <= self.scopes


class SigningKeyResolver(Protocol):
    def __call__(self, token: str) -> Any: ...


def jwks_key_resolver(jwks_url: str) -> SigningKeyResolver:
    """Look up the signing key by the token's `kid`, with caching."""
    client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300)

    def resolve(token: str) -> Any:
        return client.get_signing_key_from_jwt(token).key

    return resolve


def parse_scopes(claims: dict[str, Any]) -> frozenset[str]:
    """OAuth uses a space-separated `scope` string; some servers use `scp` lists."""
    raw = claims.get("scope", claims.get("scp", ""))
    if isinstance(raw, str):
        return frozenset(s for s in raw.split() if s)
    return frozenset(str(s) for s in raw or [])


class TokenValidator:
    def __init__(self, settings: Settings, key_resolver: SigningKeyResolver | None = None):
        self.settings = settings
        self._resolve_key: Callable[[str], Any] = key_resolver or jwks_key_resolver(settings.jwks_url)

    def validate(self, token: str) -> Principal:
        try:
            key = self._resolve_key(token)
            claims = jwt.decode(
                token,
                key=key,
                algorithms=list(self.settings.allowed_algorithms),
                audience=self.settings.resource_url,
                issuer=self.settings.issuer,
                leeway=self.settings.leeway_seconds,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError as e:
            raise AuthError("The access token expired") from e
        except jwt.InvalidAudienceError as e:
            raise AuthError("The access token was not issued for this MCP server") from e
        except jwt.InvalidIssuerError as e:
            raise AuthError("The access token was issued by an untrusted authorization server") from e
        except jwt.PyJWTError as e:
            raise AuthError("The access token is invalid") from e

        return Principal(
            subject=claims["sub"],
            client_id=claims.get("azp") or claims.get("client_id") or claims.get("cid"),  # Keycloak / RFC 9068 / Okta
            scopes=parse_scopes(claims),
            claims=claims,
            raw_token=token,
        )
