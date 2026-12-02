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


def _read_workspace_impl(workspace_id: str) -> str:
    member = authenticated_member()
    ws = WORKSPACES[workspace_id]
    if not is_workspace_member(member, ws):
        raise PermissionError('Forbidden')
    return ws['secret']


@mcp.tool()
def read_workspace(workspace_id: str) -> str:
    """Read connector data for a workspace."""
    return _read_workspace_impl(workspace_id=workspace_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
