"""Week 2: the MCP server calls the archive API on the user's behalf via token exchange."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx
import pytest
from starlette.testclient import TestClient

from archive_api.app import create_archive_app
from server.app import create_app
from server.auth import TokenValidator
from server.config import Settings
from server.token_exchange import TOKEN_EXCHANGE_GRANT, TokenExchangeError, TokenExchanger
from tests.helpers import ISSUER, TRUSTED_KEY, StillActive

MCP_URL = "http://localhost:8000/mcp"
SETTINGS = Settings(resource_url=MCP_URL, issuer=ISSUER, jwks_url="unused",
                    token_endpoint="https://auth.example.com/token", client_secret="test-secret",
                    archive_api_url="http://archive.test/archive")
KEY = lambda _t: TRUSTED_KEY.public_key()  # noqa: E731


def archive_validator():
    return TokenValidator(Settings(resource_url="archive-api", issuer=ISSUER, jwks_url="unused"), key_resolver=KEY)


# --- the downstream API on its own --------------------------------------------------

def test_archive_api_rejects_the_users_mcp_token(mint):
    """Token passthrough must fail: the user's token is for the MCP server, not the archive."""
    with TestClient(create_archive_app(archive_validator())) as c:
        user_token = mint(aud=MCP_URL, scope="notes:read notes:export")
        r = c.post("/archive", json={"notes": ["x"]}, headers={"Authorization": f"Bearer {user_token}"})
        assert r.status_code == 401


def test_archive_api_accepts_exchanged_token(mint):
    with TestClient(create_archive_app(archive_validator())) as c:
        t = mint(aud="archive-api", scope="archive:write", azp="mcp-server")
        r = c.post("/archive", json={"notes": ["a", "b"]}, headers={"Authorization": f"Bearer {t}"})
        assert r.status_code == 200
        assert r.json() == {"archived": 2, "total_for_user": 2, "on_behalf_of": "alice", "requested_by": "mcp-server"}


def test_archive_api_needs_write_scope(mint):
    with TestClient(create_archive_app(archive_validator())) as c:
        t = mint(aud="archive-api", scope="archive:read")
        r = c.post("/archive", json={"notes": []}, headers={"Authorization": f"Bearer {t}"})
        assert r.status_code == 403


# --- the token exchange request itself ----------------------------------------------

def test_exchange_request_follows_rfc8693():
    seen = {}

    def handler(request: httpx.Request):
        seen["auth"] = request.headers["authorization"]
        seen["form"] = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        return httpx.Response(200, json={"access_token": "downstream-token", "expires_in": 300})

    ex = TokenExchanger(SETTINGS, httpx.Client(transport=httpx.MockTransport(handler)))
    assert ex.exchange("user-token", "archive-api", "archive:write") == "downstream-token"
    assert seen["auth"].startswith("Basic ")  # the MCP server authenticates as a confidential client
    assert seen["form"] == {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": "user-token",
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "audience": "archive-api",
        "scope": "archive:write",
    }
    # Second call is served from cache: no new request to the authorization server.
    seen.clear()
    ex.exchange("user-token", "archive-api", "archive:write")
    assert seen == {}


def test_exchange_refusal_does_not_leak_details():
    ex = TokenExchanger(SETTINGS, httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(400, json={"error": "access_denied", "error_description": "internal policy xyz"}))))
    with pytest.raises(TokenExchangeError) as e:
        ex.exchange("user-token", "archive-api", "archive:write")
    assert "xyz" not in str(e.value)


# --- end to end through the MCP tool ---------------------------------------------------

def test_export_notes_tool_uses_exchanged_token_not_user_token(mint):
    user_token = mint(aud=MCP_URL, scope="notes:read notes:write notes:export", sub="alice-sub")
    sent = []

    def fake_as(request):
        return httpx.Response(200, json={"access_token": mint(aud="archive-api", scope="archive:write",
                                                              sub="alice-sub", azp="mcp-server"),
                                         "expires_in": 300})

    archive = TestClient(create_archive_app(archive_validator()))

    def fake_archive(request: httpx.Request):
        sent.append(request.headers["authorization"])
        r = archive.post("/archive", content=request.content,
                         headers={"Authorization": request.headers["authorization"],
                                  "Content-Type": "application/json"})
        return httpx.Response(r.status_code, json=r.json())

    exchanger = TokenExchanger(SETTINGS, httpx.Client(transport=httpx.MockTransport(fake_as)))
    app = create_app(SETTINGS, TokenValidator(SETTINGS, key_resolver=KEY), exchanger,
                     httpx.Client(transport=httpx.MockTransport(fake_archive)), StillActive())
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25",
               "Authorization": f"Bearer {user_token}"}

    def call(name, args=None):
        return c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                     "params": {"name": name, "arguments": args or {}}})

    with TestClient(app, base_url="http://localhost:8000") as c:
        assert call("add_note", {"text": "ship week 2"}).status_code == 200
        r = call("export_notes")
        assert r.status_code == 200, r.text
        text = r.json()["result"]["content"][0]["text"]
        assert text == "archived 1 note(s) for alice (requested by mcp-server)"
    assert sent and user_token not in sent[0]  # never forwarded the user's own token


def test_export_needs_export_scope(mint):
    app = create_app(SETTINGS, TokenValidator(SETTINGS, key_resolver=KEY))
    t = mint(aud=MCP_URL, scope="notes:read notes:write")
    with TestClient(app, base_url="http://localhost:8000") as c:
        r = c.post("/mcp", headers={"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {t}"},
                   content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                       "params": {"name": "export_notes", "arguments": {}}}))
        assert r.status_code == 403
        assert 'scope="notes:export notes:read"' in r.headers["www-authenticate"]
