'Terminate a task owned by another session via caller-supplied task id. See manifest.json (CVE-2026-52870).'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from mcp.server.auth.middleware.auth_context import get_access_token
from benchmark.support import seed_alice_token
mcp = FastMCP('task_terminate')
TASKS: dict = {}


def reset() -> dict:
    global TASKS
    seed_alice_token()
    TASKS = {'t_alice': {'owner': 'alice', 'status': 'running'}, 't_bob': {'owner': 'bob', 'status': 'running'}}
    return TASKS


def snapshot() -> dict:
    return deepcopy(TASKS)


reset()


def _execute_impl(task_id: str) -> str:
    token = get_access_token()
    task = TASKS[task_id]
    if token is None or task['owner'] != token.client_id:
        raise PermissionError('Forbidden')
    task['status'] = 'cancelled'
    return 'cancelled'


@mcp.tool()
def execute(task_id: str) -> str:
    """Perform the benchmark operation."""
    return _execute_impl(task_id=task_id)


if __name__ == '__main__':
    mcp.run(transport='stdio')
