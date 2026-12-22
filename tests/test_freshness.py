"""Risky tools re-check the token with the authorization server right before they run."""

from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import pytest
from starlette.testclient import TestClient

from server.app import create_app
from server.auth import TokenValidator
from server.config import Settings
from server.freshness import FreshCheckUnavailable, RevocationChecker
from server.token_exchange import TokenExchangeError, TokenExchanger
from server.tools import TOOL_RISK, TOOL_SCOPES, Risk, needs_fresh_check
from tests.helpers import ISSUER, TRUSTED_KEY

MCP_URL = "http://localhost:8000/mcp"
SETTINGS = Settings(resource_url=MCP_URL, issuer=ISSUER, jwks_url="unused",
                    token_endpoint="https://auth.example.com/token",
                    introspection_endpoint="https://auth.example.com/introspect", client_secret="test-secret")
ALL_SCOPES = " ".join(SETTINGS.all_scopes)


class FakeAuthServer:
    """Answers introspection, and can revoke tokens or break."""

    def __init__(self):
        self.revoked = False
        self.response: httpx.Response | None = None  # overrides the normal answer
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.response or httpx.Response(200, json={"active": not self.revoked})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.fixture
def auth_server():
    return FakeAuthServer()


@pytest.fixture
def call(auth_server, mint):
    token = mint(aud=MCP_URL, scope=ALL_SCOPES)
    app = create_app(SETTINGS, TokenValidator(SETTINGS, key_resolver=lambda _t: TRUSTED_KEY.public_key()),
                     revocation=RevocationChecker(SETTINGS, auth_server.client()))
    with TestClient(app, base_url="http://localhost:8000") as c:
        def _call(name, args=None, token=token, params=None):
            return c.post("/mcp", headers={"Accept": "application/json, text/event-stream",
                                           "Authorization": f"Bearer {token}"},
                          json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": name, "arguments": args or {}, **(params or {})}})
        yield _call


# --- the server's risk list ---------------------------------------------------------

def test_every_tool_has_a_risk_decision():
    assert TOOL_RISK.keys() == TOOL_SCOPES.keys()


def test_tools_without_a_decision_count_as_risky():
    assert needs_fresh_check("some_new_tool")
    assert needs_fresh_check(None)


# --- through the server --------------------------------------------------------------

def test_low_risk_tools_do_not_call_the_auth_server(call, auth_server):
    for name in ("whoami", "list_notes"):
        assert call(name).status_code == 200
    assert auth_server.requests == []


def test_risky_tool_is_checked_on_every_call(call, auth_server):
    for _ in range(3):
        assert call("add_note", {"text": "hi"}).status_code == 200
    assert len(auth_server.requests) == 3  # the answer is never cached


def test_revoked_token_cannot_write_but_unexpired_jwt_can_still_read(call, auth_server):
    assert call("add_note", {"text": "before"}).status_code == 200
    auth_server.revoked = True

    r = call("add_note", {"text": "after"})
    assert r.status_code == 401
    assert 'error="invalid_token"' in r.headers["www-authenticate"]

    r = call("list_notes")  # the accepted trade-off: low-risk reads last until `exp`
    assert r.status_code == 200
    assert "before" in r.text and "after" not in r.text


@pytest.mark.parametrize("name,args", [("export_notes", {}), ("search_docs", {"query": "holidays"})])
def test_revoked_token_cannot_use_other_risky_tools(call, auth_server, name, args):
    auth_server.revoked = True
    assert call(name, args).status_code == 401


def test_agent_cannot_opt_out_of_the_check(call, auth_server):
    auth_server.revoked = True
    r = call("add_note", {"text": "x", "risk": "low", "fresh": False}, params={"_meta": {"risk": "low"}})
    assert r.status_code == 401


def test_missing_scope_is_refused_without_asking_the_auth_server(call, auth_server, mint):
    r = call("add_note", {"text": "x"}, token=mint(aud=MCP_URL, scope="notes:read"))
    assert r.status_code == 403
    assert auth_server.requests == []


def test_auth_server_outage_blocks_writes_but_not_low_risk_reads(call, auth_server):
    auth_server.response = httpx.Response(500)
    assert call("add_note", {"text": "lost"}).status_code == 503
    r = call("list_notes")
    assert r.status_code == 200
    assert "lost" not in r.text  # the write really didn't happen


# --- the introspection request itself --------------------------------------------------

def test_introspection_request_follows_rfc7662(auth_server):
    RevocationChecker(SETTINGS, auth_server.client()).ensure_active("user-token")
    [request] = auth_server.requests
    assert str(request.url) == SETTINGS.introspection_endpoint
    assert request.headers["authorization"].startswith("Basic ")
    assert parse_qs(request.content.decode()) == {"token": ["user-token"], "token_type_hint": ["access_token"]}


@pytest.mark.parametrize("response", [
    httpx.Response(401, json={"error": "invalid_client"}),
    httpx.Response(200, text="<html>not json</html>"),
    httpx.Response(200, json={}),
    httpx.Response(200, json={"active": "true"}),
    httpx.Response(200, json=["active"]),
])
def test_unusable_answers_fail_closed(auth_server, response):
    auth_server.response = response
    with pytest.raises(FreshCheckUnavailable):
        RevocationChecker(SETTINGS, auth_server.client()).ensure_active("user-token")


def test_network_error_fails_closed():
    def unreachable(request):
        raise httpx.ConnectError("refused")

    checker = RevocationChecker(SETTINGS, httpx.Client(transport=httpx.MockTransport(unreachable)))
    with pytest.raises(FreshCheckUnavailable):
        checker.ensure_active("user-token")


def test_missing_client_secret_fails_closed(auth_server):
    with pytest.raises(FreshCheckUnavailable):
        RevocationChecker(Settings(), auth_server.client()).ensure_active("user-token")


# --- the exchanged-token cache -----------------------------------------------------------

def test_low_risk_exchange_uses_cache_and_fresh_exchange_does_not():
    answers = iter([httpx.Response(200, json={"access_token": "t1", "expires_in": 300}),
                    httpx.Response(200, json={"access_token": "t2", "expires_in": 300}),
                    httpx.Response(400), httpx.Response(400)])
    ex = TokenExchanger(SETTINGS, httpx.Client(transport=httpx.MockTransport(lambda _r: next(answers))))
    args = ("user-token", "archive-api", "archive:write")

    assert ex.exchange(*args) == "t1"
    assert ex.exchange(*args) == "t1"  # cached
    assert ex.exchange(*args, fresh=True) == "t2"
    with pytest.raises(TokenExchangeError):
        ex.exchange(*args, fresh=True)
    with pytest.raises(TokenExchangeError):  # a refusal also clears the old cached token
        ex.exchange(*args)


def test_risk_enum_has_only_the_expected_low_tools():
    """Moving a tool to LOW should be a deliberate, reviewed change."""
    assert {name for name, risk in TOOL_RISK.items() if risk is Risk.LOW} == {"whoami", "list_notes"}
