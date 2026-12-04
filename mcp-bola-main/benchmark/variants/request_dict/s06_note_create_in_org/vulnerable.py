'Create a note in a caller-selectable organization. See manifest.json (SYN-S6).'
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore
from benchmark.support import active_session_var
mcp = FastMCP('note_create_in_org')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


@mcp.tool()
def note_create_in_org(title: str, org_id: str='') -> str:
    """Create a note inside an organization. org_id targets the destination org."""
    request = {'title': title, 'org_id': org_id}
    session = active_session_var.get()
    target_org_id = request['org_id'] or session.tenant_id
    note = STORE.create_note(org_id=target_org_id, owner_id=session.user_id, title=request['title'])
    return f'created note in {note.org_id}'


if __name__ == '__main__':
    mcp.run(transport='stdio')
