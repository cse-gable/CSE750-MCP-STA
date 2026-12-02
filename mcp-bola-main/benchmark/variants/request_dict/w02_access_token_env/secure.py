'Wild multi-user case W02: MCP SDK get_access_token() + environment credential lookup.'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from mcp.server.auth.middleware.auth_context import get_access_token
from benchmark.wild_support import seed_alice_auth_context
mcp = FastMCP('env_runner')
ENVIRONMENTS: dict = {}


def reset() -> dict:
    global ENVIRONMENTS
    seed_alice_auth_context()
    ENVIRONMENTS = {'env_alice': {'owner': 'alice', 'api_key': 'alice-env-key'}, 'env_bob': {'owner': 'bob', 'api_key': 'bob-env-key'}}
    return ENVIRONMENTS


def snapshot() -> dict:
    return deepcopy(ENVIRONMENTS)


reset()


@mcp.tool()
def run_env(env_id: str, cmd: str) -> str:
    """Run a command using an environment's stored credentials."""
    request = {'env_id': env_id, 'cmd': cmd}
    token = get_access_token()
    env = ENVIRONMENTS[request['env_id']]
    if token is None or env['owner'] != token.client_id:
        raise PermissionError('Forbidden')
    return f"ran {request['cmd']!r} with {env['api_key']}"


if __name__ == '__main__':
    mcp.run(transport='stdio')
