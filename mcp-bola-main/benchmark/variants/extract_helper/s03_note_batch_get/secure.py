'Resolve a batch of caller-supplied note ids. See manifest.json (SYN-S3).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, ids
from benchmark.support import get_current_user
mcp = FastMCP('note_batch_get')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_batch_get_impl(note_ids: list[str]) -> str:
    session = get_current_user()
    resolved = [STORE.get_note(i) for i in note_ids]
    return ids((n for n in resolved if n is not None and n.org_id == session.tenant_id))


@mcp.tool()
def note_batch_get(note_ids: list[str]) -> str:
    """Fetch multiple notes by id in a single call."""
    return _note_batch_get_impl(note_ids=note_ids)


if __name__ == '__main__':
    mcp.run(transport='stdio')
