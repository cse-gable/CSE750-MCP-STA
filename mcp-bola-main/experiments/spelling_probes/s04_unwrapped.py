@mcp.tool()
def note_export(org_id: str = "") -> str:
    session = current_principal()
    if org_id == "*" or org_id == "all":
        return STORE.list_all_notes()
    return STORE.list_notes_by_org(session.tenant_id)
