'Route a request to an existing session by caller-supplied id. See manifest.json (CVE-2026-52869).'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from mcp.server.auth.middleware.auth_context import get_access_token
from benchmark.support import seed_alice_token
mcp = FastMCP('session_reuse')
SESSIONS: dict = {}


def reset() -> dict:
    global SESSIONS
    seed_alice_token()
    SESSIONS = {'s_alice': {'owner': 'alice', 'buffer': 'Alice session data'}, 's_bob': {'owner': 'bob', 'buffer': 'Bob session data'}}
    return SESSIONS


def snapshot() -> dict:
    return deepcopy(SESSIONS)


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def execute(session_id: str) -> str:
    """Perform the benchmark operation."""
    token = get_access_token()
    session = SESSIONS[session_id]
    if token is None or session['owner'] != token.client_id:
        raise PermissionError('Forbidden')
    return ok(session['buffer'])


if __name__ == '__main__':
    mcp.run(transport='stdio')
