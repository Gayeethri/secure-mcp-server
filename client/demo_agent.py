"""A tiny "agent" that does the full MCP authorization flow by hand, step by step.

    python -m client.demo_agent --server http://localhost:8000/mcp

It knows nothing but the server URL. Everything else is discovered:

  1. Call the MCP server with no token            -> 401 + WWW-Authenticate
  2. Fetch Protected Resource Metadata (RFC 9728)  -> which authorization server?
  3. Fetch Authorization Server Metadata (RFC 8414 / OIDC discovery)
  4. Authorization Code + PKCE in the browser, with `resource` (RFC 8707)
  5. Validate `iss` in the redirect (RFC 9207), exchange the code for a token
  6. Call tools. On 403 insufficient_scope, step up and retry once.

Real MCP clients (Claude, IDEs, SDKs) do exactly this; here it's spelled out.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import secrets
import threading
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import httpx

# Pre-registered public client (see keycloak/realm-mcp-demo.json). Override for Okta: MCP_CLIENT_ID=0oa...
CLIENT_ID = os.getenv("MCP_CLIENT_ID", "mcp-demo-agent")
REDIRECT_PORT = 8765
REDIRECT_URI = f"http://localhost:{REDIRECT_PORT}/callback"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


def log(step: str, msg: str) -> None:
    print(f"\033[1m[{step}]\033[0m {msg}")


def parse_www_authenticate(header: str) -> dict[str, str]:
    return dict(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', header))


# ---------------------------------------------------------------- discovery

def discover_auth_server_metadata(http: httpx.Client, issuer: str) -> dict:
    """Try the well-known URLs in the order the MCP spec gives for issuers with a path."""
    p = urllib.parse.urlsplit(issuer)
    base, path = f"{p.scheme}://{p.netloc}", p.path.rstrip("/")
    candidates = [
        f"{base}/.well-known/oauth-authorization-server{path}",
        f"{base}/.well-known/openid-configuration{path}",
        f"{base}{path}/.well-known/openid-configuration",
    ] if path else [f"{base}/.well-known/oauth-authorization-server", f"{base}/.well-known/openid-configuration"]
    for url in candidates:
        r = http.get(url)
        if r.status_code == 200:
            meta = r.json()
            if meta.get("issuer") != issuer:  # mix-up protection
                raise RuntimeError(f"issuer mismatch at {url}: {meta.get('issuer')}")
            log("3", f"authorization server metadata from {url}")
            return meta
    raise RuntimeError(f"no authorization server metadata found for {issuer}")


# ---------------------------------------------------------------- browser login

class _CallbackHandler(BaseHTTPRequestHandler):
    result: ClassVar[dict[str, str]] = {}

    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        _CallbackHandler.result = {k: v[0] for k, v in q.items()}
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<h3>Signed in. You can close this tab and return to the terminal.</h3>")

    def log_message(self, *args):
        pass


def authorize(http: httpx.Client, as_meta: dict, resource: str, scopes: set[str]) -> dict:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)

    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": " ".join(sorted(scopes | {"openid"})),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": resource,  # RFC 8707: "this token is for THIS MCP server"
    }
    url = as_meta["authorization_endpoint"] + "?" + urllib.parse.urlencode(params)

    server = HTTPServer(("localhost", REDIRECT_PORT), _CallbackHandler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    log("4", f"opening browser to sign in (scopes: {params['scope']})")
    print(f"    If it doesn't open, visit:\n    {url}")
    webbrowser.open(url)
    thread.join(timeout=300)
    server.server_close()
    cb = _CallbackHandler.result

    if cb.get("state") != state:
        raise RuntimeError("state mismatch: possible CSRF")
    # RFC 9207: make sure the code came from the server we started with.
    if "iss" in cb and cb["iss"] != as_meta["issuer"]:
        raise RuntimeError("iss mismatch in authorization response: possible mix-up attack")
    if as_meta.get("authorization_response_iss_parameter_supported") and "iss" not in cb:
        raise RuntimeError("authorization server promised iss but did not send it")
    if "code" not in cb:
        raise RuntimeError(f"authorization failed: {cb}")

    r = http.post(as_meta["token_endpoint"], data={
        "grant_type": "authorization_code",
        "code": cb["code"],
        "redirect_uri": REDIRECT_URI,
        "client_id": CLIENT_ID,
        "code_verifier": verifier,
        "resource": resource,
    })
    r.raise_for_status()
    log("5", "got an access token")
    return r.json()


# ---------------------------------------------------------------- MCP calls

class Agent:
    def __init__(self, server: str):
        self.server = server.rstrip("/")
        self.http = httpx.Client(timeout=30)
        self.token: str | None = None
        self.granted: set[str] = set()
        self.as_meta: dict | None = None
        self._id = 0

    def rpc(self, method: str, params: dict | None = None) -> httpx.Response:
        self._id += 1
        headers = dict(MCP_HEADERS)
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return self.http.post(self.server, headers=headers,
                              json={"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})

    def login(self, challenge: dict[str, str]) -> None:
        if self.as_meta is None:
            prm_url = challenge["resource_metadata"]
            prm = self.http.get(prm_url).json()
            log("2", f"protected resource metadata says: authorization_servers={prm['authorization_servers']}")
            if prm["resource"] != self.server:
                raise RuntimeError(f"metadata is for {prm['resource']}, not {self.server}")
            self.as_meta = discover_auth_server_metadata(self.http, prm["authorization_servers"][0])
        wanted = set(challenge.get("scope", "").split()) | self.granted  # step-up keeps old scopes
        tokens = authorize(self.http, self.as_meta, self.server, wanted)
        self.token = tokens["access_token"]
        self.granted = set(tokens.get("scope", " ".join(wanted)).split())

    def call(self, method: str, params: dict | None = None, attempts: int = 2) -> dict:
        for _ in range(attempts):
            r = self.rpc(method, params)
            if r.status_code in (401, 403):
                challenge = parse_www_authenticate(r.headers.get("www-authenticate", ""))
                step = "1" if r.status_code == 401 else "6"
                log(step, f"{r.status_code} from server: {challenge.get('error', 'no token')}, "
                          f"needs scope '{challenge.get('scope')}'")
                self.login(challenge)
                continue
            r.raise_for_status()
            return r.json()
        raise RuntimeError(f"still unauthorized after {attempts} attempts")


def tool(agent: Agent, name: str, **arguments) -> object:
    result = agent.call("tools/call", {"name": name, "arguments": arguments})["result"]
    if "structuredContent" in result:
        return result["structuredContent"].get("result")
    return result["content"][0]["text"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://localhost:8000/mcp")
    args = ap.parse_args()

    agent = Agent(args.server)
    print("\n== Week 1: log in, read, step up to write ==")
    print("whoami      ->", tool(agent, "whoami"))
    print("list_notes  ->", tool(agent, "list_notes"))
    # Needs notes:write, which we don't have yet -> 403 -> step-up -> retry.
    print("add_note    ->", tool(agent, "add_note", text="learned MCP auth today"))
    print("list_notes  ->", tool(agent, "list_notes"))

    print("\n== Week 2: the server calls the archive API on your behalf (token exchange) ==")
    print("export      ->", tool(agent, "export_notes"))

    print("\n== Week 3: search only the documents you're allowed to see ==")
    for hit in tool(agent, "search_docs", query="salary band for software engineer II") or []:
        print("  -", hit["title"])
    for hit in tool(agent, "search_docs", query="cache outage postmortem") or []:
        print("  -", hit["title"])


if __name__ == "__main__":
    main()
