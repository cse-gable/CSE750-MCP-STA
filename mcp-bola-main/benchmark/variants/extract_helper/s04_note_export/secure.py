'Export notes, with a wildcard scope for admins. See manifest.json (SYN-S4).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, ids, require_admin_role
from benchmark.support import active_session_var
mcp = FastMCP('note_export')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def _note_export_impl(org_id: str='') -> str:
    session = active_session_var.get()
    if org_id == '*' or org_id == 'all':
        require_admin_role(session)
        return ids(STORE.list_all_notes())
    return ids(STORE.list_notes_by_org(session.tenant_id))


@mcp.tool()
def note_export(org_id: str='') -> str:
    """Export your notes. org_id='*' exports every tenant (admin only)."""
    return _note_export_impl(org_id=org_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
