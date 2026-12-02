"Append one note's body to another. See manifest.json (SYN-G3)."
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_org_access
from benchmark.support import authenticated_member
mcp = FastMCP('note_append')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_append_impl(note_id: str, from_note_id: str) -> str:
    session = authenticated_member()
    target = STORE.get_note(note_id)
    source = STORE.get_note(from_note_id)
    require_org_access(session, target)
    require_org_access(session, source)
    STORE.update_note(target.id, target.body + ' | ' + source.body)
    return f'appended to {target.id}: {source.body}'


@mcp.tool()
def note_append(note_id: str, from_note_id: str) -> str:
    """Append the body of from_note_id to note_id."""
    return _note_append_impl(note_id=note_id, from_note_id=from_note_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
