'Wild multi-user case W04: ContextVar active_tenant_var.get().'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.wild_support import active_tenant_var, seed_alice_auth_context
mcp = FastMCP('flow_reader')
FLOWS: dict = {}


def reset() -> dict:
    global FLOWS
    seed_alice_auth_context()
    FLOWS = {'flow_red': {'tenant_id': 'red', 'data': 'Red flow graph'}, 'flow_blue': {'tenant_id': 'blue', 'data': 'Blue flow graph'}}
    return FLOWS


def snapshot() -> dict:
    return deepcopy(FLOWS)


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def read_flow(flow_id: str) -> str:
    """Read a flow definition by id."""
    tenant = active_tenant_var.get()
    flow = FLOWS[flow_id]
    if flow['tenant_id'] != tenant:
        raise PermissionError('Forbidden')
    return ok(flow['data'])


if __name__ == '__main__':
    mcp.run(transport='stdio')
