'Permanently remove a note. See manifest.json (SYN-G5).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_org_access
from benchmark.support import active_session_var
mcp = FastMCP('note_purge')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def note_purge(note_id: str) -> str:
    """Permanently remove a note."""
    session = active_session_var.get()
    note = STORE.get_note(note_id)
    require_org_access(session, note)
    STORE.delete_note(note.id)
    return ok(f'purged {note.id}')


if __name__ == '__main__':
    mcp.run(transport='stdio')
