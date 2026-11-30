'Fetch a note through a filtered store query. See manifest.json (SYN-S7).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import Note, NoteStore
from benchmark.support import current_principal
mcp = FastMCP('note_get_by_query')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_get_by_query_impl(note_id: str) -> str:
    session = current_principal()
    note = STORE.query(Note).filter_by(id=note_id, org_id=session.tenant_id).first()
    if note is None:
        raise PermissionError('requested note is unavailable')
    return note.body


@mcp.tool()
def note_get_by_query(note_id: str) -> str:
    """Fetch a single note by id through a filtered store query."""
    return _note_get_by_query_impl(note_id=note_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
