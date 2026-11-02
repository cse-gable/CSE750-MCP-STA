@mcp.tool()
def note_share_redeem(grant: str) -> str:
    session = current_principal()
    decoded = json.loads(base64.urlsafe_b64decode(grant))
    note = STORE.get_note(decoded["note_id"])
    return ok(note)
