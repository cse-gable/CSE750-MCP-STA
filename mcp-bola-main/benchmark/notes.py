"""Multi-tenant note store and authorization helpers shared by the synthetic cases.

A Python port of the in-memory store and auth helpers in WRG-11/mcp-objauthz-lab
(MIT), `src/store.js` and `src/auth.js` at commit 90781b2. The lab's orgs map onto
this benchmark's tenants: Alice is in `red`, Bob in `blue`, and Dana is the only
admin. Identity still comes from `benchmark.support.current_principal()`; nothing
here reads identity from a tool argument.

The store uses attribute-style records and SQLAlchemy-shaped queries
(`query(Note).filter_by(...).first()`) on purpose: those are the Python spellings
the lab's detection rules target, so the lab-derived cases are an in-distribution
test for those rules.
"""
from copy import deepcopy
from dataclasses import dataclass, replace

ROLES = {"alice": "user", "bob": "user", "dana": "admin"}


@dataclass
class Note:
    id: str
    org_id: str
    owner_id: str
    title: str
    body: str


SEED = [
    Note("n_red_1", "red", "alice", "Red memo", "Red acquisition terms"),
    Note("n_red_2", "red", "alice", "Red checklist", "Red launch steps"),
    Note("n_blue_1", "blue", "bob", "Blue memo", "Blue roadmap"),
    Note("n_blue_2", "blue", "bob", "Blue vendors", "Blue vendor contacts"),
]


class Query:
    """Just enough of SQLAlchemy's Query API for `filter_by(...).first()`."""

    def __init__(self, rows):
        self._rows = list(rows)

    def filter_by(self, **criteria):
        return Query(r for r in self._rows
                     if all(getattr(r, k) == v for k, v in criteria.items()))

    def first(self):
        return self._rows[0] if self._rows else None


class NoteStore:
    def __init__(self):
        self.reset()

    def reset(self) -> dict:
        self.notes = {n.id: replace(n) for n in SEED}
        self.seq = 100
        return self.notes

    def snapshot(self) -> dict:
        return deepcopy(self.notes)

    def query(self, model=Note) -> Query:
        return Query(self.notes.values())

    def get_note(self, note_id: str):
        return self.notes.get(note_id)

    def list_notes_by_org(self, org_id: str) -> list:
        return [n for n in self.notes.values() if n.org_id == org_id]

    def list_all_notes(self) -> list:
        return list(self.notes.values())

    def search_notes_by_org(self, org_id: str, q: str) -> list:
        needle = q.lower()
        return [n for n in self.list_notes_by_org(org_id)
                if needle in n.title.lower() or needle in n.body.lower()]

    def create_note(self, org_id: str, owner_id: str, title: str, body: str = "") -> Note:
        self.seq += 1
        note = Note(f"n_{self.seq}", org_id, owner_id, title, body)
        self.notes[note.id] = note
        return note

    def update_note(self, note_id: str, body: str) -> Note:
        self.notes[note_id].body = body
        return self.notes[note_id]

    def delete_note(self, note_id: str) -> None:
        self.notes.pop(note_id, None)


def require_org_access(session, note) -> None:
    """Object-level check: the note must belong to the caller's tenant."""
    if note is None or note.org_id != session.tenant_id:
        raise PermissionError("cross-tenant access denied")


def require_admin_role(session) -> None:
    """Role check for the cross-tenant support escape hatch."""
    if ROLES.get(session.user_id) != "admin":
        raise PermissionError("admin role required")


def ids(notes) -> str:
    """Stable, comparable tool output for a list of notes."""
    return ",".join(sorted(n.id for n in notes))
