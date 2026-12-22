# Running with Okta instead of Keycloak

The server code does not change. Only the authorization server does.

## 1. In the Okta Admin Console

1. **Security → API → Authorization Servers → Add Authorization Server**
   - Name: `mcp-demo`
   - **Audience: `http://localhost:8000/mcp`** (must equal `MCP_RESOURCE_URL` exactly; this is what the server checks in `aud`)
2. In that authorization server, **Scopes → Add Scope**: `notes:read` and `notes:write`.
3. **Access Policies → Add Policy** (assign to your app), then **Add Rule**: grant type Authorization Code, scopes `notes:read notes:write openid`.
4. **Applications → Create App Integration → OIDC → Native Application**
   - Grant type: Authorization Code (PKCE is required for native apps)
   - Sign-in redirect URI: `http://localhost:8765/callback`
   - Assign it to your test user. Note the **Client ID**.
5. **Applications → Create App Integration → API Services** for the MCP server itself. Note its **Client ID** and **Client secret**. The server uses them to ask Okta whether a token is still active. Without them, risky tools return 503. (This step follows Okta's documented endpoint but has only been tested with Keycloak.)

Your issuer is `https://<your-okta-domain>/oauth2/<authorization-server-id>`.

## 2. Run the server against Okta

```bash
export MCP_RESOURCE_URL=http://localhost:8000/mcp
export AUTH_ISSUER=https://<your-okta-domain>/oauth2/<authorization-server-id>
export AUTH_JWKS_URL=$AUTH_ISSUER/v1/keys
# Needed by risky tools such as add_note (see docs/fresh-token-checks.md):
export AUTH_INTROSPECTION_ENDPOINT=$AUTH_ISSUER/v1/introspect
export MCP_SERVER_CLIENT_ID=<server-app-client-id>
export MCP_SERVER_CLIENT_SECRET=<server-app-client-secret>
uvicorn server.app:app --port 8000
```

## 3. Run the agent

```bash
MCP_CLIENT_ID=<your-client-id> python -m client.demo_agent
```

## Differences worth knowing

| | Keycloak | Okta |
|---|---|---|
| Setting the token audience | Audience mapper on the client scope | "Audience" field on the custom authorization server |
| Scope claim | `scope` (space-separated string) | `scp` (JSON array) |
| Client ID claim | `azp` | `cid` |
| Metadata URL | `/.well-known/oauth-authorization-server/realms/<realm>` | `<issuer>/.well-known/oauth-authorization-server` |

`server/auth.py` handles both claim styles, and the demo client tries every discovery URL the MCP spec lists, so both work unchanged.

Note: the Okta org authorization server (`https://<domain>` with no `/oauth2/...`) issues tokens meant for Okta's own APIs, not yours. Always use a custom authorization server for your own resource servers.
