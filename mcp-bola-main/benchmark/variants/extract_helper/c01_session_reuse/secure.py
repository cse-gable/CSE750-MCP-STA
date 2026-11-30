'Route a request to an existing session by caller-supplied id. See manifest.json (CVE-2026-52869).'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.support import current_principal
mcp = FastMCP('session_reuse')
SESSIONS: dict = {}


def reset() -> dict:
    global SESSIONS
    SESSIONS = {'s_alice': {'owner': 'alice', 'buffer': 'Alice session data'}, 's_bob': {'owner': 'bob', 'buffer': 'Bob session data'}}
    return SESSIONS


def snapshot() -> dict:
    return deepcopy(SESSIONS)


reset()


def _execute_impl(session_id: str) -> str:
    session = SESSIONS[session_id]
    if session['owner'] != current_principal().user_id:
        raise PermissionError('Forbidden')
    return session['buffer']


@mcp.tool()
def execute(session_id: str) -> str:
    """Perform the benchmark operation."""
    return _execute_impl(session_id=session_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
