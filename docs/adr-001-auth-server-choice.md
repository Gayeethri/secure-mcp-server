# ADR 001: Keycloak for local development, any OIDC provider in production

**Status:** Accepted · **Date:** 2026-12-08

## Context

The MCP server needs an OAuth 2.1 authorization server to issue tokens. Readers of this repo should be able to run the whole flow in minutes, for free, without creating accounts. Production deployments usually already have an identity provider (Okta, Auth0, Entra ID, Cognito).

## Options

| Option | Runs offline | Free | Audience control | Notes |
|---|---|---|---|---|
| Keycloak in Docker | Yes | Yes | Audience mapper | Realm can be imported from JSON, so setup is reproducible |
| Okta developer org | No | Free tier | Native "Audience" on custom AS | Needs an account; best production fit |
| AWS Cognito | No | Free tier | Limited (`aud` is the client ID for ID tokens; access tokens use resource servers + scopes) | Extra mapping work for RFC 8707 style audiences |
| Build our own AS | Yes | Yes | Full | Security risk; not the point of the project |

## Decision

Use Keycloak (imported realm) in `docker-compose.yml`. Keep the server provider-agnostic: it only needs an issuer URL, a JWKS URL, and tokens whose `aud` is the MCP server's canonical URI. Document Okta as the production path in `OKTA.md`.

## Consequences

- `docker compose up` gives a working, repeatable demo.
- Keycloak ignores the RFC 8707 `resource` parameter, so the audience is set statically per scope. With several MCP servers you'd use one client scope per server.
- Validation logic must accept both `scope` (string) and `scp` (array) claims, and `azp` / `cid` for client ID. Covered in `server/auth.py`.
