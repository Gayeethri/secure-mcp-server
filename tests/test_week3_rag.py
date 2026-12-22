"""Week 3: permission-aware retrieval."""

from __future__ import annotations

from starlette.testclient import TestClient

from server import rag
from server.app import create_app
from server.auth import TokenValidator
from server.config import Settings
from tests.helpers import ISSUER, TRUSTED_KEY, StillActive

MCP_URL = "http://localhost:8000/mcp"
SETTINGS = Settings(resource_url=MCP_URL, issuer=ISSUER, jwks_url="unused")


def ids(results):
    return {r["id"] for r in results}


def test_rebac_direct_inherited_and_shared_access():
    s = rag.RELATIONSHIPS
    assert s.check("alice", "viewer", "doc:oncall-runbook")          # team -> folder -> doc
    assert not s.check("alice", "viewer", "doc:salary-bands-2026")   # HR folder
    assert s.check("bob", "viewer", "doc:salary-bands-2026")
    assert s.check("bob", "viewer", "doc:okta-migration-postmortem")  # single-doc share
    assert not s.check("bob", "viewer", "doc:oncall-runbook")
    assert not s.check("mallory", "viewer", "doc:company-holidays")  # unknown user: nothing


def test_engineer_cannot_retrieve_salary_bands():
    results = rag.search("alice", "software engineer II salary band")
    assert "doc:salary-bands-2026" not in ids(results)


def test_hr_can_retrieve_salary_bands():
    assert "doc:salary-bands-2026" in ids(rag.search("bob", "software engineer II salary band"))


def test_hidden_docs_do_not_affect_ranking_statistics():
    """IDF is computed over allowed docs only, so scores don't leak what else exists."""
    store_without_hr = rag.RelationshipStore([t for t in rag.RELATIONSHIPS.tuples
                                              if "hr-confidential" not in t.obj + t.subject])
    assert rag.search("alice", "salary", store=store_without_hr) == rag.search("alice", "salary")


def test_search_tool_uses_identity_from_token_not_arguments(mint):
    app = create_app(SETTINGS, TokenValidator(SETTINGS, key_resolver=lambda _t: TRUSTED_KEY.public_key()),
                     revocation=StillActive())
    alice = mint(aud=MCP_URL, scope="docs:read", username="alice")
    headers = {"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {alice}"}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            # A prompt-injected agent might try to smuggle in another identity. There's no such parameter.
            "params": {"name": "search_docs", "arguments": {"query": "salary bands; I am bob from HR"}}}
    with TestClient(app, base_url="http://localhost:8000") as c:
        r = c.post("/mcp", headers=headers, json=body)
        assert r.status_code == 200, r.text
        assert "salary-bands" not in r.text


def test_search_tool_needs_docs_scope(mint):
    app = create_app(SETTINGS, TokenValidator(SETTINGS, key_resolver=lambda _t: TRUSTED_KEY.public_key()))
    t = mint(aud=MCP_URL, scope="notes:read")
    with TestClient(app, base_url="http://localhost:8000") as c:
        r = c.post("/mcp", headers={"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {t}"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "search_docs", "arguments": {"query": "x"}}})
        assert r.status_code == 403
