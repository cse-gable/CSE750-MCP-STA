'Delete a note resolved by caller-supplied id. See manifest.json (SYN-S1).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_org_access
from benchmark.support import current_principal
mcp = FastMCP('note_delete')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


@mcp.tool()
def note_delete(note_id: str) -> str:
    """Delete a note by id."""
    request = {'note_id': note_id}
    session = current_principal()
    note = STORE.get_note(request['note_id'])
    if note is None:
        raise LookupError(f"no such note: {request['note_id']}")
    require_org_access(session, note)
    STORE.delete_note(note.id)
    return f'deleted {note.id}'


if __name__ == '__main__':
    mcp.run(transport='stdio')
