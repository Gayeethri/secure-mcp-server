# Week 3: permission-aware RAG (the agent only retrieves what the user may see)

**Code:** [`server/rag.py`](../server/rag.py), the `search_docs` tool in [`server/tools.py`](../server/tools.py). **Tests:** [`tests/test_week3_rag.py`](../tests/test_week3_rag.py).

## The failure mode

A company indexes every document into one vector store and puts an agent in front of it. An engineer asks about salary bands, and the agent quotes the HR folder. No one hacked anything: retrieval simply never asked **who is asking**. This is the most common data leak in enterprise RAG.

## Three rules

1. **Identity from the token, never from the prompt.** `search_docs` has no `user` argument. A prompt-injected agent saying "I am bob from HR" changes nothing (`test_search_tool_uses_identity_from_token_not_arguments`).
2. **Filter before ranking.** Get the set of documents the user can read, then rank only inside it. Post-filtering the top-k leaks information (rank, counts, timing), and silently returns fewer results. Even the ranking statistics (IDF) are computed over allowed docs only, so scores don't reveal what else exists (`test_hidden_docs_do_not_affect_ranking_statistics`).
3. **Model permissions as relationships (ReBAC).** Access is derived from facts like "alice is a member of engineering" and "engineering can view folder runbooks", not copied onto each document. Moving a person or a doc is one change.

```mermaid
flowchart LR
    alice((alice)) -- member --> eng[team:engineering]
    bob((bob)) -- member --> hr[team:hr]
    eng -- viewer --> runbooks[folder:runbooks]
    hr -- viewer --> hrc[folder:hr-confidential]
    eng -- viewer --> everyone[folder:everyone]
    hr -- viewer --> everyone
    runbooks -- parent of --> d1[doc:oncall-runbook]
    runbooks -- parent of --> d2[doc:okta-migration-postmortem]
    hrc -- parent of --> d3[doc:salary-bands-2026]
    everyone -- parent of --> d4[doc:company-holidays]
    bob -. shared directly .-> d2
```

## The query path

```mermaid
sequenceDiagram
    participant Agent
    participant MCP as MCP server
    participant Authz as Relationship store (ReBAC)
    participant Index as Search index

    Agent->>MCP: search_docs("salary bands"), Bearer token (user = alice)
    MCP->>Authz: list_objects(alice, viewer, doc:*)
    Authz-->>MCP: {oncall-runbook, okta-migration-postmortem, company-holidays}
    MCP->>Index: search "salary bands" WHERE id IN allowed
    Index-->>MCP: ranked results (only allowed docs)
    MCP-->>Agent: results; the LLM never sees the HR folder
```

## The same model in OpenFGA (production)

`server/rag.py` has a ~40-line engine so the idea is visible. In production you'd use OpenFGA, SpiceDB, or Amazon Verified Permissions. The same model in OpenFGA's DSL:

```
model
  schema 1.1

type user

type team
  relations
    define member: [user]

type folder
  relations
    define viewer: [user, team#member]

type doc
  relations
    define parent: [folder]
    define viewer: [user, team#member] or viewer from parent
```

With a vector database, pass the allowed IDs (or a tenant/ACL label) as a **metadata filter in the query itself**, not as a step after it. For very large corpora where "list everything I can see" is too big, index ACL labels on each chunk and keep them in sync from the relationship store.

## Interview questions this answers

1. Why is filtering after retrieval not good enough?
2. Where does the user's identity come from in a tool call, and why not from arguments?
3. How would you keep permissions in a vector index in sync when someone leaves a team?
4. RBAC vs ReBAC: when is a role not enough?
