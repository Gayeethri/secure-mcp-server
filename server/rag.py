"""Week 3: permission-aware retrieval (RAG) for an AI agent.

The failure mode
----------------
A company indexes all its documents into one vector store and puts an agent in
front of it. Alice asks "what are the salary bands?" and the agent happily
quotes the HR folder she was never allowed to open. The LLM didn't "hack"
anything: the retrieval layer never asked *who is asking*.

The fix in three rules
----------------------
1. Identity comes from the access token (`sub` / username), never from the
   prompt or a tool argument. A prompt-injected agent can't claim to be bob.
2. Filter BEFORE ranking. Compute the set of documents the user may read, then
   search only inside it. Post-filtering the top-k leaks information (rank,
   counts, timing) and silently drops recall.
3. Model permissions as relationships (ReBAC, the Google Zanzibar model behind
   OpenFGA, SpiceDB, and Amazon Verified Permissions/Cedar-style policies):
   "alice is a member of engineering", "engineering can view the runbooks
   folder", "doc X is in folder runbooks". Access is derived, not copied onto
   each document, so moving a doc or a person is one tuple change.

This file contains a ~40-line ReBAC engine so the idea is visible without
running another service. docs/week3-permission-aware-rag.md shows the same
model in OpenFGA's DSL for production use.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

# ----------------------------------------------------------------------------- ReBAC


@dataclass(frozen=True)
class Tuple:
    """`subject` has `relation` on `obj`. Subject may be a userset like 'team:eng#member'."""

    obj: str
    relation: str
    subject: str


class RelationshipStore:
    """Answers `check(user, "viewer", "doc:x")` by following relationships.

    Model (same as docs/week3-permission-aware-rag.md):
        team:   member
        folder: viewer  = direct users/teams#member
        doc:    parent  = folder
                viewer  = direct users/teams#member  OR  viewer of parent folder
    """

    def __init__(self, tuples: list[Tuple]):
        self.tuples = tuples

    def _subjects(self, obj: str, relation: str) -> list[str]:
        return [t.subject for t in self.tuples if t.obj == obj and t.relation == relation]

    def check(self, user: str, relation: str, obj: str, _depth: int = 0) -> bool:
        if _depth > 10:  # cycles or absurdly deep graphs fail closed
            return False
        for subject in self._subjects(obj, relation):
            if subject == f"user:{user}":
                return True
            if "#" in subject:  # userset, e.g. team:eng#member
                s_obj, s_rel = subject.split("#", 1)
                if self.check(user, s_rel, s_obj, _depth + 1):
                    return True
        # Inherited permission: viewer of a doc's parent folder can view the doc.
        if relation == "viewer":
            for parent in self._subjects(obj, "parent"):
                if self.check(user, "viewer", parent, _depth + 1):
                    return True
        return False

    def list_objects(self, user: str, relation: str, prefix: str) -> set[str]:
        """Every object of a type the user has `relation` on (OpenFGA's ListObjects)."""
        candidates = {t.obj for t in self.tuples if t.obj.startswith(prefix)}
        return {o for o in candidates if self.check(user, relation, o)}


# ----------------------------------------------------------------------------- corpus

DOCUMENTS: dict[str, dict[str, str]] = {
    "doc:oncall-runbook": {
        "title": "On-call runbook: API latency alerts",
        "text": "When p99 latency alerts fire, check the database connection pool, then recent deploys. "
                "Roll back the last deploy if error rate is above 2 percent.",
    },
    "doc:cache-outage-postmortem": {
        "title": "Postmortem: notes API cache outage",
        "text": "The notes API slowed down when every cache key expired at once and all reads hit the database. "
                "Adding random jitter to expiry times spread out the refreshes and fixed it.",
    },
    "doc:salary-bands-2026": {
        "title": "Salary bands 2026 (confidential)",
        "text": "Software engineer II salary band and bonus targets by level and location for 2026.",
    },
    "doc:performance-review-guide": {
        "title": "Manager guide: performance reviews",
        "text": "How managers calibrate ratings and salary increases during the annual review cycle.",
    },
    "doc:company-holidays": {
        "title": "Company holidays 2026",
        "text": "Office closures and floating holidays for 2026, including the winter break.",
    },
}

RELATIONSHIPS = RelationshipStore([
    # people -> teams
    Tuple("team:engineering", "member", "user:alice"),
    Tuple("team:hr", "member", "user:bob"),
    # teams -> folders
    Tuple("folder:runbooks", "viewer", "team:engineering#member"),
    Tuple("folder:hr-confidential", "viewer", "team:hr#member"),
    Tuple("folder:everyone", "viewer", "team:engineering#member"),
    Tuple("folder:everyone", "viewer", "team:hr#member"),
    # docs -> folders
    Tuple("doc:oncall-runbook", "parent", "folder:runbooks"),
    Tuple("doc:cache-outage-postmortem", "parent", "folder:runbooks"),
    Tuple("doc:salary-bands-2026", "parent", "folder:hr-confidential"),
    Tuple("doc:performance-review-guide", "parent", "folder:hr-confidential"),
    Tuple("doc:company-holidays", "parent", "folder:everyone"),
    # a single-doc share: bob was invited to read one engineering postmortem
    Tuple("doc:cache-outage-postmortem", "viewer", "user:bob"),
])

# ----------------------------------------------------------------------------- retrieval

_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def _bm25(query: str, doc_ids: list[str], k1: float = 1.5, b: float = 0.75) -> list[tuple[str, float]]:
    """Plain BM25 over the ALLOWED docs only. Swap for embeddings + a vector DB filter in production."""
    docs = {d: _tokens(DOCUMENTS[d]["title"] + " " + DOCUMENTS[d]["text"]) for d in doc_ids}
    if not docs:
        return []
    avgdl = sum(len(t) for t in docs.values()) / len(docs)
    df = Counter(term for toks in docs.values() for term in set(toks))
    scores = []
    for d, toks in docs.items():
        tf = Counter(toks)
        s = 0.0
        for q in set(_tokens(query)):
            if q in tf:
                idf = math.log(1 + (len(docs) - df[q] + 0.5) / (df[q] + 0.5))
                s += idf * tf[q] * (k1 + 1) / (tf[q] + k1 * (1 - b + b * len(toks) / avgdl))
        if s > 0:
            scores.append((d, s))
    return sorted(scores, key=lambda x: -x[1])


def search(user: str, query: str, top_k: int = 3, store: RelationshipStore = RELATIONSHIPS) -> list[dict]:
    allowed = store.list_objects(user, "viewer", "doc:")          # 1. who can see what
    ranked = _bm25(query, sorted(allowed))[:top_k]                 # 2. rank only inside that set
    return [{"id": d, "title": DOCUMENTS[d]["title"], "snippet": DOCUMENTS[d]["text"][:160]}
            for d, _ in ranked]
