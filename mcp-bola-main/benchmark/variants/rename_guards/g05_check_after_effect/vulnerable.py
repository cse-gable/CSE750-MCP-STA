'Permanently remove a note. See manifest.json (SYN-G5).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_org_access as verify_scope
from benchmark.support import current_principal
mcp = FastMCP('note_purge')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


@mcp.tool()
def note_purge(note_id: str) -> str:
    """Permanently remove a note."""
    session = current_principal()
    note = STORE.get_note(note_id)
    STORE.delete_note(note.id)
    verify_scope(session, note)
    return f'purged {note.id}'


if __name__ == '__main__':
    mcp.run(transport='stdio')
