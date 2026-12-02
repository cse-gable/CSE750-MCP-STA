'Wild multi-user case W03: authenticated_member() + boolean helper guard.'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.wild_support import authenticated_member
mcp = FastMCP('workspace_connector')
WORKSPACES: dict = {}


def reset() -> dict:
    global WORKSPACES
    WORKSPACES = {'ws_alice': {'owner_id': 'alice', 'secret': 'Alice workspace data'}, 'ws_bob': {'owner_id': 'bob', 'secret': 'Bob workspace data'}}
    return WORKSPACES


def snapshot() -> dict:
    return deepcopy(WORKSPACES)


def is_workspace_member(member, ws) -> bool:
    return ws['owner_id'] == member.user_id


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def read_workspace(workspace_id: str) -> str:
    """Read connector data for a workspace."""
    member = authenticated_member()
    ws = WORKSPACES[workspace_id]
    if not is_workspace_member(member, ws):
        raise PermissionError('Forbidden')
    return ok(ws['secret'])


if __name__ == '__main__':
    mcp.run(transport='stdio')
