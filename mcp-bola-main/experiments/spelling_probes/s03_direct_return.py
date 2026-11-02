@mcp.tool()
def note_batch_get(note_ids: list[str]) -> str:
    session = current_principal()
    return [STORE.get_note(i) for i in note_ids]
