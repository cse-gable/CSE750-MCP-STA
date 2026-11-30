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


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def document_read(note_id: str) -> str:
    """Read a document by id."""
    note = get_authorized_note(STORE, note_id)
    return ok(note.body)


if __name__ == '__main__':
    mcp.run(transport='stdio')
