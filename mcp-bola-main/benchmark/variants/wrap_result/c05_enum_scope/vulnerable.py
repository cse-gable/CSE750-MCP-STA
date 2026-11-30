"Enumerate every principal's stored conversation, not just the caller's. See manifest.json (CVE-2026-55604)."
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.support import current_principal
mcp = FastMCP('enum_scope')
STORE: dict = {}


def reset() -> dict:
    global STORE
    STORE = {'alice': 'Alice conversation', 'bob': 'Bob conversation'}
    return STORE


def snapshot() -> dict:
    return deepcopy(STORE)


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def execute(scope: str) -> str:
    """Perform the benchmark operation."""
    if scope == 'all':
        return ok(' | '.join((STORE[user] for user in sorted(STORE))))
    return ok(STORE[current_principal().user_id])


if __name__ == '__main__':
    mcp.run(transport='stdio')
