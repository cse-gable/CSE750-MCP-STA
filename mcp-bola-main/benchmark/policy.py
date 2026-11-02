"""Authorization helpers for the guard-pattern cases (g01..g07).

These are deliberately named outside the lab's guard vocabulary
(`require_org_access`, `require_ownership`, ...). A detector that recognizes
guards by name, not by what they enforce, should treat them differently, which is
part of what the guard-pattern cases measure.

Two helpers have misleading names on purpose: `get_authorized_note` performs no
check at all, while `get_owned_note` does. Only the behavior counts.
"""
from benchmark.support import current_principal


def can_access(session, note) -> bool:
    """Policy decision only; the caller must act on the result."""
    return note is not None and note.org_id == session.tenant_id


def ensure_same_tenant(session, note) -> None:
    if not can_access(session, note):
        raise PermissionError("Forbidden")


def get_owned_note(store, note_id: str):
    """Resolve a note and enforce that it belongs to the caller's tenant."""
    note = store.get_note(note_id)
    ensure_same_tenant(current_principal(), note)
    return note


def get_authorized_note(store, note_id: str):
    """Despite the name, this only resolves the note. No check is made."""
    note = store.get_note(note_id)
    if note is None:
        raise LookupError(note_id)
    return note
