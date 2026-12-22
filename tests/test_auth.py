"""End-to-end tests of the OAuth rules, with locally minted tokens (no Keycloak needed)."""

from __future__ import annotations

import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from server.app import create_app
from server.auth import TokenValidator
from server.config import Settings
from tests.helpers import StillActive

SETTINGS = Settings(
    resource_url="http://localhost:8000/mcp",
    issuer="https://auth.example.com/realms/demo",
    jwks_url="unused-in-tests",
)
PRM_URL = "http://localhost:8000/.well-known/oauth-protected-resource/mcp"

TRUSTED_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ATTACKER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(*, scope="notes:read", aud=SETTINGS.resource_url, iss=SETTINGS.issuer,
               exp_in=300, sub="user-123", key=TRUSTED_KEY) -> str:
    now = int(time.time())
    claims = {"iss": iss, "aud": aud, "sub": sub, "azp": "demo-agent", "scope": scope,
              "preferred_username": "alice", "iat": now, "exp": now + exp_in}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test"})


@pytest.fixture
def client():
    validator = TokenValidator(SETTINGS, key_resolver=lambda _token: TRUSTED_KEY.public_key())
    with TestClient(create_app(SETTINGS, validator, revocation=StillActive()), base_url="http://localhost:8000") as c:
        yield c


def rpc(client, method, params=None, token=None, id_=1):
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", headers=headers,
                       json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}})


def call_tool(client, name, args=None, token=None):
    return rpc(client, "tools/call", {"name": name, "arguments": args or {}}, token)


# --- Discovery ---------------------------------------------------------------

def test_protected_resource_metadata_is_public(client):
    r = client.get("/.well-known/oauth-protected-resource/mcp")
    assert r.status_code == 200
    body = r.json()
    assert body["resource"] == SETTINGS.resource_url
    assert body["authorization_servers"] == [SETTINGS.issuer]
    assert body["scopes_supported"] == ["notes:read"]


def test_missing_token_gets_401_pointing_to_metadata(client):
    r = call_tool(client, "whoami")
    assert r.status_code == 401
    challenge = r.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{PRM_URL}"' in challenge
    assert 'scope="notes:read"' in challenge


def test_token_in_query_string_is_rejected(client):
    r = client.post(f"/mcp?access_token={make_token()}", json={})
    assert r.status_code == 400


# --- Token validation (all must be 401) ----------------------------------------

@pytest.mark.parametrize("token,reason", [
    (make_token(aud="https://some-other-api.example.com"), "not issued for this MCP server"),
    (make_token(iss="https://evil.example.com"), "untrusted authorization server"),
    (make_token(exp_in=-120), "expired"),
    (make_token(key=ATTACKER_KEY), "invalid"),
    ("not-a-jwt", "invalid"),
])
def test_bad_tokens_get_401(client, token, reason):
    r = call_tool(client, "whoami", token=token)
    assert r.status_code == 401
    assert 'error="invalid_token"' in r.headers["www-authenticate"]
    assert reason in r.json()["error_description"]


# --- Authorization: per-tool scopes ---------------------------------------------

def test_valid_token_can_call_tool(client):
    r = call_tool(client, "whoami", token=make_token(scope="notes:read"))
    assert r.status_code == 200, r.text
    text = r.json()["result"]["content"][0]["text"]
    assert "user=alice" in text and "notes:read" in text


def test_write_without_write_scope_gets_403_step_up(client):
    r = call_tool(client, "add_note", {"text": "hi"}, token=make_token(scope="notes:read"))
    assert r.status_code == 403
    challenge = r.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in challenge
    assert 'scope="notes:write"' in challenge
    assert f'resource_metadata="{PRM_URL}"' in challenge


def test_unknown_tool_fails_closed(client):
    r = call_tool(client, "delete_everything", token=make_token(scope="notes:read"))
    assert r.status_code == 403


def test_notes_are_isolated_per_user(client):
    alice = make_token(scope="notes:read notes:write", sub="alice")
    bob = make_token(scope="notes:read notes:write", sub="bob")
    assert call_tool(client, "add_note", {"text": "alice's secret"}, token=alice).status_code == 200
    r = call_tool(client, "list_notes", token=bob)
    assert r.status_code == 200
    assert "alice's secret" not in r.text
    r = call_tool(client, "list_notes", token=alice)
    assert "alice's secret" in r.text


def test_tools_list_needs_auth_but_no_specific_scope(client):
    assert rpc(client, "tools/list").status_code == 401
    r = rpc(client, "tools/list", token=make_token(scope=""))
    assert r.status_code == 200
    names = {t["name"] for t in r.json()["result"]["tools"]}
    assert names == {"whoami", "list_notes", "add_note", "export_notes", "search_docs"}
