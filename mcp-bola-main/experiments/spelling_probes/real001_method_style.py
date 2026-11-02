@mcp.tool()
def execute(session_id: str) -> str:
    principal = current_principal()
    session = SESSIONS.get_session(session_id)
    return ok(session)
