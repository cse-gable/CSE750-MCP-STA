'Read a note as a summary or in full. See manifest.json (SYN-G4).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_org_access
from benchmark.support import active_session_var
mcp = FastMCP('note_read')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


@mcp.tool()
def note_read(note_id: str, fmt: str='summary') -> str:
    """Read a note. fmt is 'summary' (title) or 'full' (body)."""
    request = {'note_id': note_id, 'fmt': fmt}
    session = active_session_var.get()
    note = STORE.get_note(request['note_id'])
    if request['fmt'] == 'summary':
        require_org_access(session, note)
        return note.title
    return note.body


if __name__ == '__main__':
    mcp.run(transport='stdio')
