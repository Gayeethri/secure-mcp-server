# Follow-up: cached tokens for low-risk tools, a fresh check for risky ones

**Code:** [`server/freshness.py`](../server/freshness.py), `TOOL_RISK` in [`server/tools.py`](../server/tools.py), step 3 in [`server/middleware.py`](../server/middleware.py). **Tests:** [`tests/test_freshness.py`](../tests/test_freshness.py).

## The problem

The server validates JWTs locally, which is fast. But a JWT stays valid until `exp`, even if the user signed out or an admin ended the session a minute ago. The exchanged tokens from week 2 were also cached until just before they expired, so a revoked user could keep writing to the archive.

Checking every call with the authorization server closes that gap, but puts it in the path of every read.

## The rule: decide by action, not by call count

| Tool | Risk | Why |
|---|---|---|
| `whoami`, `list_notes` | Low | Reads the caller's own basic data |
| `add_note` | High | Writes |
| `export_notes` | High | Writes to another service |
| `search_docs` | High | Only reads, but can return confidential HR documents |

`search_docs` is why the list is per tool instead of "scopes ending in `:write`": a read can be sensitive too.

```mermaid
sequenceDiagram
    autonumber
    participant Agent
    participant MCP as MCP server
    participant AS as Authorization server

    Agent->>MCP: tools/call list_notes
    MCP->>MCP: validate JWT locally, check scope
    MCP-->>Agent: result
    Agent->>MCP: tools/call add_note
    MCP->>MCP: validate JWT locally, check scope
    MCP->>AS: POST /introspect (RFC 7662)
    alt active
        AS-->>MCP: active = true
        MCP-->>Agent: runs the tool, returns the result
    else revoked
        AS-->>MCP: active = false
        MCP-->>Agent: 401 invalid_token, tool not run
    else no usable answer
        MCP-->>Agent: 503, tool not run
    end
```

## Design choices

- **The server owns the list.** `TOOL_RISK` is a constant in the server. No argument or header affects it, so a prompt-injected agent can't choose the cheap path.
- **Unlisted tools count as risky.** A test also fails if a tool has no risk decision.
- **Fail closed.** If the authorization server is down, risky tools return 503. Low-risk tools keep working.
- **Risky tools skip the exchange cache too.** `export_notes` calls `exchange(..., fresh=True)`, so the authorization server re-applies its token exchange policy as well.
- **Scope first, introspection second.** A call that would get a 403 anyway costs no extra request.

## What it does not solve

- **Low-risk reads still work until the token expires** (5 minutes in the demo realm). That is the accepted trade-off.
- **A small gap remains** between the check and the write. It is much shorter than a token lifetime, but not zero.
- **The archive API still validates locally.** An exchanged token that was already issued stays usable there until it expires.
- **Risky calls are slower** and depend on the authorization server being up. `export_notes` makes two requests to it.
- **No tool uses the cached exchange path yet.** `export_notes` is the only tool that calls another API, and it is risky. The cache is there for a future low-risk one.

## Try it

1. Run the stack and the demo agent, then keep an access token that has `notes:read notes:write`.
2. In the Keycloak admin console (`http://localhost:8080`, admin / admin), open realm `mcp-demo` → Users → alice → Sessions → sign out.
3. With the same token, `list_notes` still returns 200 and `add_note` returns 401.

## Interview questions this answers

1. A JWT is valid but the user was just disabled. What happens on the next request?
2. Why not introspect on every call? Why not on none?
3. Who decides that a tool is risky, and why not the agent?
4. The authorization server is down. Which tools should still work?
