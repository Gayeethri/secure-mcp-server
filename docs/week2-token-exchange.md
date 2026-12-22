# Week 2: an AI agent calling another API on the user's behalf

**Code:** [`server/token_exchange.py`](../server/token_exchange.py), the `export_notes` tool in [`server/tools.py`](../server/tools.py), [`archive_api/app.py`](../archive_api/app.py). **Tests:** [`tests/test_week2_token_exchange.py`](../tests/test_week2_token_exchange.py).

## The problem

The agent asks the MCP server to "export my notes to the archive". The archive is a *different* service. The MCP server must call it **as the user**, not as itself, and without holding anything that could be replayed elsewhere.

| Shortcut | Why it fails |
|---|---|
| Forward the user's token | Its `aud` is the MCP server. A correct archive API rejects it (our test proves this). One that accepts it accepts *any* token: the "token passthrough" anti-pattern the MCP spec forbids. |
| Use a service-account key | The archive can't tell which user acted. No per-user limits, useless audit log, and the key can do everything for everyone. |
| Ask the user for a second login | Works, but the agent now holds two broad tokens, and the UX is poor. |

## The fix: OAuth 2.0 Token Exchange (RFC 8693)

```mermaid
sequenceDiagram
    autonumber
    participant Agent
    participant MCP as MCP server (confidential client "mcp-server")
    participant AS as Authorization server
    participant Archive as Archive API (aud "archive-api")

    Agent->>MCP: tools/call export_notes<br/>Bearer user token (aud = MCP, scope = notes:export ...)
    MCP->>MCP: validate user token, check notes:export
    MCP->>AS: POST /token grant_type=token-exchange<br/>subject_token = user token, audience = archive-api, scope = archive:write<br/>+ MCP server's own client credentials
    AS->>AS: policy: is mcp-server allowed to exchange for this user and this audience?
    AS-->>MCP: new token: sub = alice, azp = mcp-server, aud = archive-api, scope = archive:write, short-lived
    MCP->>Archive: POST /archive, Bearer new token
    Archive->>Archive: validate: aud = archive-api, scope archive:write
    Archive-->>MCP: archived for alice, requested by mcp-server
```

What the new token gives you:

- **Audience-bound**: only the archive accepts it.
- **Down-scoped**: `archive:write` only, nothing else the user can do.
- **Same user** (`sub`), so per-user rules and audit still work.
- **Visible chain**: `azp = mcp-server` says *which service* acted for the user.
- **Central policy**: the authorization server decides who may exchange for what. Revoke it there, once.

## How it's configured in Keycloak (26.2+)

In [`keycloak/realm-mcp-demo.json`](../keycloak/realm-mcp-demo.json):

- `mcp-server` is a **confidential** client with `standard.token.exchange.enabled = true`.
- Keycloak only allows the exchange if the requester (`mcp-server`) is in the subject token's `aud`, so each user-facing scope adds `mcp-server` as an audience next to the MCP URL.
- The `archive:write` scope is an optional scope of `mcp-server` and adds audience `archive-api`.
- `archive-api` is a bearer-only client: it exists so it can be an audience.

Auth0 (Okta) made the same pattern generally available as "On-Behalf-Of Token Exchange" in May 2026. Any authorization server that supports RFC 8693 works with this code: set `AUTH_TOKEN_ENDPOINT`, `MCP_SERVER_CLIENT_ID` and `MCP_SERVER_CLIENT_SECRET`.

## Interview questions this answers

1. Why can't the MCP server just forward the user's token downstream?
2. How does the downstream API know both *who the user is* and *which service called it*?
3. Where should the policy "service X may act for users towards API Y" live, and why there?
4. What would you cache, for how long, and keyed by what? (See `TokenExchanger._cache`, and [when to skip it](fresh-token-checks.md).)
