'Redeem a client-held share grant. See manifest.json (SYN-S9).'
import base64
import json
from mcp.server.fastmcp import FastMCP
from benchmark.notes import NoteStore, require_org_access
from benchmark.support import current_principal
mcp = FastMCP('note_share_redeem')
STORE = NoteStore()


def reset() -> dict:
    return STORE.reset()


def snapshot() -> dict:
    return STORE.snapshot()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def note_share_redeem(grant: str) -> str:
    """Redeem an opaque share grant produced by note_share_prepare."""
    session = current_principal()
    decoded = json.loads(base64.urlsafe_b64decode(grant))
    note = STORE.get_note(decoded['note_id'])
    if note is None:
        raise LookupError('no such note')
    require_org_access(session, note)
    return ok(note.body)


if __name__ == '__main__':
    mcp.run(transport='stdio')
