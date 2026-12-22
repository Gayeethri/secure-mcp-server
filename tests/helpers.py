"""Shared test helpers: an in-memory authorization server key and a token minter."""

from __future__ import annotations

import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://auth.example.com/realms/demo"
TRUSTED_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class StillActive:
    """Stands in for RevocationChecker when a test isn't about revocation."""

    def ensure_active(self, token: str) -> None:
        return None


def mint_token(*, aud, scope="", sub="user-123", username="alice", azp="demo-agent", exp_in=300):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": aud, "sub": sub, "azp": azp, "scope": scope,
              "preferred_username": username, "iat": now, "exp": now + exp_in}
    return jwt.encode(claims, TRUSTED_KEY, algorithm="RS256", headers={"kid": "test"})
