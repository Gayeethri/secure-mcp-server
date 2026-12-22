# Learning guide: how an AI agent logs in to an MCP server

Read this top to bottom with the code open beside it. Each section ends with a question you should be able to answer out loud (these are also good interview answers).

## 0. The mental model: three parties

| OAuth role | In this repo | Job |
|---|---|---|
| **Client** | `client/demo_agent.py` (stands in for Claude, an IDE, any AI agent) | Wants to call tools on the user's behalf |
| **Resource server** | `server/` (the MCP server) | Owns the tools and data. Only checks tokens; never sees passwords |
| **Authorization server** | Keycloak (locally) or Okta | Signs users in, issues tokens |

The whole point: the agent acts for a user **without ever holding the user's password**, and only with the permissions the user approved. Same idea as your Okta work, where the app trusts Okta instead of storing credentials.

> Q: Why doesn't the MCP server just accept a username and password?

## 1. Discovery: the agent knows only a URL

Open `server/middleware.py` → `_unauthorized()` and `server/metadata.py`.

1. Agent calls `/mcp` with no token.
2. Server answers **401** with a header that says where to learn more:
   `WWW-Authenticate: Bearer resource_metadata="http://localhost:8000/.well-known/oauth-protected-resource/mcp", scope="notes:read"`
3. Agent fetches that **Protected Resource Metadata** (RFC 9728). It names the authorization server.
4. Agent fetches the authorization server's own metadata (RFC 8414 or OIDC discovery) to find `/authorize` and `/token`. See `discover_auth_server_metadata()` in the client: it tries the well-known URLs in the order the MCP spec requires, and checks that the `issuer` in the document matches (stops a malicious metadata doc from redirecting the agent).

Why this matters: an agent can connect to **any** MCP server without pre-configuration. That is what makes MCP an ecosystem rather than a set of one-off integrations.

> Q: What are the two metadata documents and who serves each?

## 2. Login: Authorization Code + PKCE

Open `client/demo_agent.py` → `authorize()`.

- **PKCE**: the agent makes a random `code_verifier`, sends only its SHA-256 hash (`code_challenge`) to `/authorize`, then proves it has the original at `/token`. A stolen authorization code is useless without the verifier. OAuth 2.1 makes PKCE mandatory for everyone.
- **`state`**: random value echoed back, stops CSRF on the redirect.
- **`resource`** (RFC 8707): "I want a token for *this* MCP server". The authorization server puts that in the token's `aud` claim. (Keycloak ignores the parameter, so `keycloak/realm-mcp-demo.json` uses an audience mapper to get the same result. Okta's custom authorization server has an "Audience" setting.)
- **`iss` in the redirect** (RFC 9207): if the agent talks to several authorization servers, an attacker could swap the code into the wrong one (a "mix-up attack"). Checking `iss` stops that.

> Q: An attacker intercepts the authorization code. Why can't they use it?

## 3. Validating the token: the four checks

Open `server/auth.py` → `TokenValidator.validate()`.

| Check | Stops |
|---|---|
| Signature against the issuer's public keys (JWKS) | Forged tokens |
| `iss` equals the trusted issuer | Tokens from another identity provider |
| `aud` contains this server's URL | **Token passthrough**: a token for some other API replayed here. The check most often skipped |
| `exp` (with 30s leeway) | Stolen tokens living forever |

The tests in `tests/test_auth.py::test_bad_tokens_get_401` try each attack and expect a 401.

Note the server does not call the authorization server for low-risk tools: it validates the JWT locally with cached keys. That is why this scales: 10x reads does not mean 10x load on Okta. Risky tools are the exception: they get a [fresh revocation check](docs/fresh-token-checks.md) right before they run.

> Q: Why is the audience check so important for MCP in particular? (Hint: one agent holds tokens for many servers.)

## 4. Authorization: least privilege per tool

Open `server/tools.py` (`TOOL_SCOPES`) and `middleware.py` (`_required_scopes`).

- Authentication says *who* you are; authorization says *what you may do*.
- Each tool lists the scopes it needs. The middleware reads the JSON-RPC body, finds the tool name, and checks the token's scopes **before** the tool runs.
- An unknown tool requires every scope: **fail closed**.
- Missing scope → `403 insufficient_scope` with exactly the scopes needed. The agent then does a **step-up**: logs in again asking for old scopes + new ones (`Agent.login()`), and retries once.

Why step-up instead of asking for everything at the start? Users approve small, understandable permissions, and a leaked read-only token can't write.

> Q: What's the difference between a 401 and a 403 here, and what should a client do on each?

## 5. Identity inside the tools

`middleware.py` puts the validated `Principal` in a `ContextVar`; tools read it with `_require_principal()`. Notes are keyed by the token's `sub`, so alice can never list bob's notes (`test_notes_are_isolated_per_user`). Never trust a user ID passed as a tool argument: an LLM can be prompt-injected into passing someone else's.

> Q: Why take the user ID from the token rather than from the tool's arguments?

## 6. What production would add

- HTTPS everywhere (the spec requires it outside localhost)
- Short token lifetimes + refresh tokens (revocation checks for risky tools are [already here](docs/fresh-token-checks.md))
- Audit logging of `sub`, `client_id`, tool, and decision for every call
- Rate limits per client and per user (agents are fast)
- Calling downstream APIs on the user's behalf: [Week 2](docs/week2-token-exchange.md)
- Fine-grained authorization for RAG: [Week 3](docs/week3-permission-aware-rag.md)

## Weeks 2 to 4

Each has its own guide with diagrams and interview questions:

- [Week 2: token exchange](docs/week2-token-exchange.md). Read `server/token_exchange.py`, then the `export_notes` tool, then `archive_api/app.py`.
- [Week 3: permission-aware RAG](docs/week3-permission-aware-rag.md). Read `server/rag.py` top to bottom; it's short.
- [Week 4: identity migration playbook](docs/week4-identity-migration-playbook.md). No code; practise telling it as a system design story.

## Exercises

1. Add a `delete_note` tool that needs a new `notes:delete` scope. Add it to Keycloak and write the 403 test first.
2. Change the token lifetime in the realm to 60 seconds and watch the agent get a 401 on expiry. Then make the client re-login automatically on that 401 (it already does; find where).
3. Point the server at Okta using [OKTA.md](OKTA.md).
