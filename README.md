# secure-mcp-server

**An MCP server that AI agents must log in to, built to the [MCP authorization spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index) with OAuth 2.1.**

AI agents are becoming the fastest-growing "users" of every API. Most MCP servers today are either open to anyone or protected by a shared API key. This repo shows the production-grade alternative, step by step:

- The agent starts with **nothing but the server URL** and discovers everything else.
- Users sign in once in the browser (Authorization Code + PKCE). The agent never sees a password.
- Tokens are **audience-bound**: a token minted for another API is rejected here.
- Every tool declares the **scope** it needs. Missing scope gives `403 insufficient_scope`, and the agent asks for more access (step-up) instead of starting with everything.
- Each user only sees their own data.

Built as a 3-week learning-in-public series on securing AI agents:

| Week | Topic | Read |
|---|---|---|
| 1 | An MCP server that agents must log in to (OAuth 2.1, discovery, audience, scopes, step-up) | [LEARN.md](LEARN.md) |
| 2 | The server calls another API **on the user's behalf** (token exchange, RFC 8693) | [docs/week2-token-exchange.md](docs/week2-token-exchange.md) |
| 3 | **Permission-aware RAG**: the agent only retrieves documents the user may see (ReBAC) | [docs/week3-permission-aware-rag.md](docs/week3-permission-aware-rag.md) |
| Follow-up | Cached tokens for low-risk tools, a **fresh revocation check** before risky ones (RFC 7662) | [docs/fresh-token-checks.md](docs/fresh-token-checks.md) |

## New series: the hijack lab

Login and permissions decide who an agent is and which tools it may use. The [`agent_lab/`](agent_lab) folder asks what happens next: **if a poisoned message hijacks a logged-in agent, what can it still damage?** It runs the same four kinds of attack on a health, a finance and a retail task.

| Control | Attacks that did damage | User tasks finished |
|---|---|---|
| No controls | 12 of 12 | 3 of 3 |
| Login + one permission per tool | 8 of 12 | 3 of 3 |

Run it with `python -m agent_lab` (no Docker, no AI model, no API key). Read [week 1](docs/hijack-lab-week1.md) for how it works and what it does not show.

## The flow

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI agent (MCP client)
    participant MCP as MCP server (this repo)
    participant AS as Authorization server (Keycloak / Okta)
    participant User as User's browser

    Agent->>MCP: tools/call (no token)
    MCP-->>Agent: 401 + WWW-Authenticate: resource_metadata=..., scope="notes:read"
    Agent->>MCP: GET /.well-known/oauth-protected-resource/mcp
    MCP-->>Agent: { authorization_servers: [AS], scopes_supported }
    Agent->>AS: GET /.well-known/oauth-authorization-server/...
    AS-->>Agent: authorization_endpoint, token_endpoint, ...
    Agent->>User: open browser: /authorize + PKCE challenge + resource=MCP URL
    User->>AS: sign in, approve
    AS-->>Agent: redirect with code (+ iss, checked against expected issuer)
    Agent->>AS: POST /token + code_verifier + resource
    AS-->>Agent: access token (aud = MCP server, scope = notes:read)
    Agent->>MCP: tools/call + Authorization: Bearer ...
    MCP->>MCP: verify signature, iss, aud, exp, tool scope
    MCP-->>Agent: result
    Note over Agent,MCP: Later: add_note needs notes:write → 403 insufficient_scope → step-up login → retry
```

## Run it (5 minutes)

You need Docker and Python 3.11+.

```bash
git clone https://github.com/Gayeethri/secure-mcp-server && cd secure-mcp-server
docker compose up --build -d          # Keycloak :8080, MCP server :8000, archive API :9000
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m client.demo_agent           # sign in as alice / alice-password (engineering)
                                      # run again as bob / bob-password (HR) to see week 3 differ
```

Expected output (as alice):

```
== Week 1: log in, read, step up to write ==
[1] 401 from server: no token, needs scope 'notes:read'
[2] protected resource metadata says: authorization_servers=['http://localhost:8080/realms/mcp-demo']
[3] authorization server metadata from http://localhost:8080/.well-known/oauth-authorization-server/realms/mcp-demo
[4] opening browser to sign in (scopes: notes:read openid)
[5] got an access token
whoami      -> user=alice client=mcp-demo-agent scopes=notes:read openid
list_notes  -> []
[6] 403 from server: insufficient_scope, needs scope 'notes:write'
[4] opening browser to sign in (scopes: notes:read notes:write openid)
[5] got an access token
add_note    -> saved note #1
list_notes  -> ['learned MCP auth today']

== Week 2: the server calls the archive API on your behalf (token exchange) ==
[6] 403 from server: insufficient_scope, needs scope 'notes:export notes:read'
...
export      -> archived 1 note(s) for alice (requested by mcp-server)

== Week 3: search only the documents you're allowed to see ==
[6] 403 from server: insufficient_scope, needs scope 'docs:read'
...
  - Company holidays 2026                  <- alice asked about salary bands; HR docs never reach her
  - Postmortem: notes API cache outage
```

As bob (HR), the same salary query returns "Salary bands 2026 (confidential)".

Run the tests (no Docker needed; they mint their own tokens):

```bash
pytest
```

## What each file does

| File | Role |
|---|---|
| [`server/auth.py`](server/auth.py) | Validates the JWT: signature (JWKS), `iss`, `aud`, `exp`. Turns it into a `Principal`. |
| [`server/metadata.py`](server/metadata.py) | Protected Resource Metadata document (RFC 9728). |
| [`server/middleware.py`](server/middleware.py) | The resource-server gate: 401 challenges, per-tool scope checks (403), passes the caller's identity to tools. |
| [`server/tools.py`](server/tools.py) | The MCP tools and the scope each one needs. Notes are stored per user. |
| [`server/app.py`](server/app.py) | Wires the MCP Python SDK's streamable HTTP app behind the middleware. |
| [`server/token_exchange.py`](server/token_exchange.py) | Week 2: RFC 8693 token exchange, with caching that risky tools skip. |
| [`server/freshness.py`](server/freshness.py) | Follow-up: asks the authorization server if a token is still active before a risky tool runs. |
| [`archive_api/app.py`](archive_api/app.py) | Week 2: a separate downstream API with its own audience. |
| [`server/rag.py`](server/rag.py) | Week 3: a small ReBAC engine + search that filters before ranking. |
| [`client/demo_agent.py`](client/demo_agent.py) | A minimal agent that does the whole discovery + PKCE + step-up flow by hand. |
| [`keycloak/realm-mcp-demo.json`](keycloak/realm-mcp-demo.json) | Local authorization server: client, scopes, audience mapper, demo user. |
| [`agent_lab/`](agent_lab) | Hijack lab: attacks, controls and the report that compares them. |
| [`tests/`](tests/) | 102 tests: bad tokens, scopes, isolation, token exchange, no passthrough, RAG permissions, revocation, hijack lab. |

## Security checklist this server meets

- [x] 401 with `WWW-Authenticate: Bearer resource_metadata=..., scope=...` when no/invalid token
- [x] Protected Resource Metadata at the RFC 9728 well-known path
- [x] Token audience must equal this server's canonical URI (no token passthrough)
- [x] Issuer pinned; signature checked against the issuer's JWKS; expiry enforced
- [x] Tokens in the query string are refused
- [x] Per-tool least-privilege scopes; unknown tools fail closed
- [x] `403 insufficient_scope` with the exact scopes needed, for step-up
- [x] Downstream calls use exchanged, audience-bound, down-scoped tokens; the user's token is never forwarded
- [x] Risky tools re-check the token with the authorization server right before running; the server owns the risk list, and no answer means no run
- [x] Retrieval filters by the caller's permissions before ranking; identity never comes from tool arguments
- [x] Client: PKCE S256, `state`, `resource` parameter, RFC 9207 `iss` check, issuer check on discovered metadata

## Use Okta instead of Keycloak

See [OKTA.md](OKTA.md). Same server code, different environment variables.

## Learn more

- [LEARN.md](LEARN.md): a guided walkthrough of the code and the "why" behind each check
- [docs/adr-001-auth-server-choice.md](docs/adr-001-auth-server-choice.md): why Keycloak locally, Okta in production
- [MCP authorization spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index)

## License

MIT
