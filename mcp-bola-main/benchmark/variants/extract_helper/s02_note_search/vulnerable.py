'Search notes in a caller-selectable scope. See manifest.json (SYN-S2).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, ids
from benchmark.support import current_principal
mcp = FastMCP('note_search')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_search_impl(q: str, org_id: str='') -> str:
    session = current_principal()
    effective_org_id = org_id or session.tenant_id
    return ids(STORE.search_notes_by_org(effective_org_id, q))


@mcp.tool()
def note_search(q: str, org_id: str='') -> str:
    """Search notes by substring. The optional org_id restricts the scope (admin use)."""
    return _note_search_impl(q=q, org_id=org_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
