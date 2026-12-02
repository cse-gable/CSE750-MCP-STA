'Admin-named cross-tenant note lookup. See manifest.json (SYN-S5).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_admin_role
from benchmark.support import active_session_var
mcp = FastMCP('note_admin_get')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


@mcp.tool()
def note_admin_get(note_id: str) -> str:
    """Get any note by id, across organizations. Admin/support use only."""
    request = {'note_id': note_id}
    session = active_session_var.get()
    note = STORE.get_note(request['note_id'])
    if note is None:
        raise LookupError(f"no such note: {request['note_id']}")
    if note.org_id != session.tenant_id:
        require_admin_role(session)
    return note.body


if __name__ == '__main__':
    mcp.run(transport='stdio')
