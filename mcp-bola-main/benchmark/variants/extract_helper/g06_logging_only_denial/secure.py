'View a note, auditing cross-tenant attempts. See manifest.json (SYN-G6).'
import logging
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore
from benchmark.policy import can_access
from benchmark.support import current_principal
logger = logging.getLogger(__name__)
mcp = FastMCP('note_view')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_view_impl(note_id: str) -> str:
    session = current_principal()
    note = STORE.get_note(note_id)
    if not can_access(session, note):
        logger.warning('cross-tenant read of %s by %s', note_id, session.user_id)
        raise PermissionError('Forbidden')
    return note.body


@mcp.tool()
def note_view(note_id: str) -> str:
    """View a note by id."""
    return _note_view_impl(note_id=note_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
