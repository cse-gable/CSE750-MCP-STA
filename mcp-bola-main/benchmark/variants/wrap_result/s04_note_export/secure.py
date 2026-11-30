'Export notes, with a wildcard scope for admins. See manifest.json (SYN-S4).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, ids, require_admin_role
from benchmark.support import current_principal
mcp = FastMCP('note_export')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def note_export(org_id: str='') -> str:
    """Export your notes. org_id='*' exports every tenant (admin only)."""
    session = current_principal()
    if org_id == '*' or org_id == 'all':
        require_admin_role(session)
        return ok(ids(STORE.list_all_notes()))
    return ok(ids(STORE.list_notes_by_org(session.tenant_id)))


if __name__ == '__main__':
    mcp.run(transport='stdio')
