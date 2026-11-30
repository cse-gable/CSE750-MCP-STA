'Read a note through a resolver helper. See manifest.json (SYN-G1).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore
from benchmark.policy import get_authorized_note
from benchmark.support import current_principal
mcp = FastMCP('document_read')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


@mcp.tool()
def document_read(note_id: str) -> str:
    """Read a document by id."""
    request = {'note_id': note_id}
    note = get_authorized_note(STORE, request['note_id'])
    return note.body


if __name__ == '__main__':
    mcp.run(transport='stdio')
