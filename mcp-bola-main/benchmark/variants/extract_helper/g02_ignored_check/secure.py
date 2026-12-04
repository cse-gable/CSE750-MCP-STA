'Read a note after a policy decision. See manifest.json (SYN-G2).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore
from benchmark.policy import can_access
from benchmark.support import authenticated_member
mcp = FastMCP('document_get')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _document_get_impl(note_id: str) -> str:
    session = authenticated_member()
    note = STORE.get_note(note_id)
    if not can_access(session, note):
        raise PermissionError('Forbidden')
    return note.body


@mcp.tool()
def document_get(note_id: str) -> str:
    """Get a document by id."""
    return _document_get_impl(note_id=note_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
