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


def _note_read_impl(note_id: str, fmt: str='summary') -> str:
    session = active_session_var.get()
    note = STORE.get_note(note_id)
    if fmt == 'summary':
        require_org_access(session, note)
        return note.title
    return note.body


@mcp.tool()
def note_read(note_id: str, fmt: str='summary') -> str:
    """Read a note. fmt is 'summary' (title) or 'full' (body)."""
    return _note_read_impl(note_id=note_id, fmt=fmt)


if __name__ == '__main__':
    mcp.run(transport='stdio')
