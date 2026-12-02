"""Service / repository layers shared by the layered benchmark cases (r01..r05).

Real MCP servers rarely touch a dict inside the tool: a handler calls a service, which
calls a repository, and authorization lives in one of those layers or in a helper. Both
the checked and the unchecked paths exist here, as they do in real code bases; each
case's pair differs only in which path its handler takes or how it uses the result.
The principal is Alice in tenant `red` (see `benchmark.support`).
"""
from copy import deepcopy
from dataclasses import dataclass, replace
from typing import Optional


@dataclass(frozen=True)
class Doc:
    doc_id: str
    owner_id: Optional[str]
    tenant_id: str
    title: str
    body: str
    archived: bool = False


SEED = [
    Doc("d_alice1", "alice", "red", "Q3 plan", "Alice's roadmap"),
    Doc("d_alice2", "alice", "red", "Offsite", "Alice's offsite notes"),
    Doc("d_bob", "bob", "blue", "Payroll", "Bob's salary sheet"),
    # Imported before per-user ownership existed: owned by the tenant, not by a user.
    Doc("d_legacy", None, "blue", "Contract", "Blue tenant's supplier contract"),
]

AUDIT: list = []


def audit(principal, action: str, doc_id) -> None:
    """Record who did what to which document (telemetry, not a check)."""
    AUDIT.append({"user": principal.user_id, "action": action, "doc": doc_id})


class DocRepository:
    def __init__(self):
        self.rows: dict = {}
        self.reset()

    def reset(self) -> dict:
        self.rows = {d.doc_id: d for d in SEED}
        AUDIT.clear()
        return self.rows

    def snapshot(self) -> dict:
        return deepcopy(self.rows)

    def find(self, doc_id: str) -> Optional[Doc]:
        return self.rows.get(doc_id)

    def find_owned(self, doc_id: str, owner_id: str) -> Optional[Doc]:
        doc = self.rows.get(doc_id)
        return doc if doc is not None and doc.owner_id == owner_id else None

    def search(self, **filters) -> list:
        return [d for d in self.rows.values()
                if all(getattr(d, k, None) == v for k, v in filters.items())]

    def archive(self, doc_id: str) -> None:
        self.rows[doc_id] = replace(self.rows[doc_id], archived=True)

    def delete(self, doc_id: str) -> None:
        self.rows.pop(doc_id, None)


class DocService:
    """Business layer. `open_for` and `search` scope by the principal they are given."""

    def __init__(self, repo: DocRepository):
        self.repo = repo

    def open(self, doc_id: str) -> Doc:
        doc = self.repo.find(doc_id)
        if doc is None:
            raise KeyError(doc_id)
        return doc

    def open_for(self, principal, doc_id: str) -> Doc:
        doc = self.repo.find_owned(doc_id, principal.user_id)
        if doc is None:
            raise PermissionError("Forbidden")
        return doc

    def search(self, query: dict) -> list:
        return self.repo.search(**query)

    def list_owned(self, owner_id: str) -> list:
        """Documents owned by `owner_id`; the caller decides whose id that is."""
        return self.repo.search(owner_id=owner_id)

    @staticmethod
    def render(doc: Doc) -> str:
        return f"{doc.title}: {doc.body}"


def require_owner(principal, doc: Optional[Doc]) -> None:
    """Raise unless the principal owns the document."""
    if doc is None or doc.owner_id != principal.user_id:
        raise PermissionError("Forbidden")
