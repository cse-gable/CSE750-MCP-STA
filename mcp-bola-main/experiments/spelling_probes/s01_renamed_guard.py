@mcp.tool()
def note_delete(note_id: str) -> str:
    session = current_principal()
    note = STORE.get_note(note_id)
    ensure_same_tenant(session, note)
    STORE.delete_note(note.id)
    return f"deleted {note.id}"
