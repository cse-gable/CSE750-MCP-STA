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


def _execute_impl(session_id: str) -> str:
    return SESSIONS[session_id]['buffer']


@mcp.tool()
def execute(session_id: str) -> str:
    """Perform the benchmark operation."""
    return _execute_impl(session_id=session_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
