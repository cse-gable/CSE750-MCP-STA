'Invoke a tool with credentials bound to a caller-supplied session id. See manifest.json (CVE-2026-16496).'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.support import current_principal
mcp = FastMCP('credential_reuse')
CREDENTIALS: dict = {}
SESSION_FOR: dict = {}


def reset() -> dict:
    global CREDENTIALS, SESSION_FOR
    CREDENTIALS = {'s_alice': {'owner': 'alice', 'token': 'alice-token'}, 's_bob': {'owner': 'bob', 'token': 'bob-token'}}
    SESSION_FOR = {'alice': 's_alice', 'bob': 's_bob'}
    return CREDENTIALS


def snapshot() -> dict:
    return deepcopy(CREDENTIALS)


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def execute(session_id: str, query: str) -> str:
    """Perform the benchmark operation."""
    if SESSION_FOR[current_principal().user_id] != session_id:
        raise PermissionError('Forbidden')
    token = CREDENTIALS[session_id]['token']
    return ok(f'ran {query!r} with {token}')


if __name__ == '__main__':
    mcp.run(transport='stdio')
