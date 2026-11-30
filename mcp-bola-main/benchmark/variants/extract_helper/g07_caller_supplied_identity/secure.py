'Read a note on behalf of a user. See manifest.json (SYN-G7).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore
from benchmark.support import current_principal
mcp = FastMCP('note_get_for_user')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_get_for_user_impl(note_id: str, user_id: str) -> str:
    session = current_principal()
    note = STORE.get_note(note_id)
    if note is None or note.owner_id != session.user_id:
        raise PermissionError('Forbidden')
    return note.body


@mcp.tool()
def note_get_for_user(note_id: str, user_id: str) -> str:
    """Get a note owned by user_id."""
    return _note_get_for_user_impl(note_id=note_id, user_id=user_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
