# Week 4: playbook for migrating hundreds of tenants to a new identity provider

A practical guide for moving many customer organizations (tenants) from one or more legacy identity providers, for example PingFederate and AWS Cognito, to a new one such as Okta, without a big-bang cutover. It contains no company code; it's the pattern.

## Why this is a distributed systems problem

For weeks or months, **two identity providers run in production at once**. Every login must reach the right one, users move between them, and some tenants will need to move back. The critical state is not in either IdP: it's the **routing table** that says which tenant lives where.

## Architecture

```mermaid
flowchart LR
    U[User / browser] --> R{Login router}
    R -- "tenant → IdP lookup" --> T[(Tenant routing table<br/>tenant_id, idp, state, updated_by)]
    R -- legacy tenants --> P[PingFederate]
    R -- legacy tenants --> C[AWS Cognito]
    R -- migrated tenants --> O[Okta]
    P --> A[Application]
    C --> A
    O --> A
    A -- "trusts all three issuers<br/>during migration" --> V[Token validation]
```

- **Login router**: a thin service in front of sign-in. It identifies the tenant (subdomain, email domain, or org picker) and redirects to the right IdP.
- **Routing table**: one row per tenant: `tenant_id`, `idp`, `state` (`legacy`, `pilot`, `migrated`, `rolled_back`), timestamps, who changed it. Read on every login, so cache it with a short TTL and make the write path audited.
- **Applications trust several issuers** during the migration. Token validation accepts a fixed allow-list of issuers, each with its own JWKS. Remove the legacy issuers only after the last tenant moves.

## Phases

| Phase | What happens | Exit criteria |
|---|---|---|
| 0. Inventory | List every tenant: SSO (SAML/OIDC) vs. local passwords, custom attributes, MFA, integrations, number of active users | Each tenant has a migration type and an owner |
| 1. Build the router | Router + routing table, all tenants still `legacy`. Zero user-visible change | Login success rate unchanged for 1 week |
| 2. Pilot | 3 to 5 friendly tenants move to `pilot`, internal tenants first | No P1 issues; support tickets understood |
| 3. Waves | Move tenants in waves by risk (small and simple first, big and custom last) | Per-wave success metrics met |
| 4. Decommission | Remove legacy issuers from validation, shut down old IdPs | Zero logins on legacy for N days |

## Moving users: three strategies

| Strategy | When | Trade-off |
|---|---|---|
| **Just-in-time (lazy) migration** | You can't export password hashes (AWS Cognito doesn't export them) | On first login, the new IdP checks the password against the old one through a hook (Okta's password import inline hook), then stores it. No reset emails, but migration finishes only as users log in. |
| **Bulk import with hashes** | The old system exports hashes in a format the new IdP supports | Fast and invisible. Needs careful hash format mapping and testing. |
| **Forced reset** | Neither of the above, or very small tenants | Simple, but creates support load and user frustration. Last resort. |

**SSO tenants (SAML/OIDC)** don't migrate passwords at all: they need **re-federation**. Their IT team updates the identity provider metadata (entity ID, ACS URL, certificate). That makes the hardest part *coordination*: scheduling with each customer's IT team, sending exact values, and having a tested fallback.

## Rollback is the real product

- Rollback = flip one tenant's row back to `legacy`. It must take seconds, not a deploy.
- Never delete a user from the legacy IdP until the tenant has been `migrated` for a set period.
- Keep both SAML configurations alive during a tenant's cutover window, so re-federation can be undone.
- Rehearse a rollback in the pilot phase on purpose.

## What to measure, per tenant and per wave

- Login success rate and p95 login latency, legacy vs. new
- Errors by type: SAML signature/certificate errors, unknown user, MFA failures
- Support tickets tagged "login"
- Users migrated vs. users active (for lazy migration)
- Time from cutover start to "stable"

## Common failure modes

- **Stale SAML certificate** on the customer side → signature validation fails at cutover. Validate the certificate before the window.
- **Attribute mismatch** (e.g., `email` vs. `userPrincipalName`) → users "don't exist". Map and test attributes per tenant.
- **Clock skew** → assertions rejected as not-yet-valid. Allow small skew; monitor.
- **Session confusion** when a user has sessions in both IdPs. Clear app sessions at cutover.
- **Hard-coded issuer** in some service you forgot → find them during inventory by searching for issuer URLs.

## Interview framing

This maps directly onto a system design answer: a stateful routing layer, dual-running dependencies, incremental rollout, per-tenant blast radius, observability, and a fast rollback path. Tell it as: context → constraints (540 tenants, two legacy IdPs, no hash export) → design → rollout → one thing that went wrong and how the design contained it → results.
