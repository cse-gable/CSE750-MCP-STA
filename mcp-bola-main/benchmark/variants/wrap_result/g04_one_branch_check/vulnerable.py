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


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def note_read(note_id: str, fmt: str='summary') -> str:
    """Read a note. fmt is 'summary' (title) or 'full' (body)."""
    session = active_session_var.get()
    note = STORE.get_note(note_id)
    if fmt == 'summary':
        require_org_access(session, note)
        return ok(note.title)
    return ok(note.body)


if __name__ == '__main__':
    mcp.run(transport='stdio')
