'Terminate a task owned by another session via caller-supplied task id. See manifest.json (CVE-2026-52870).'
from copy import deepcopy
from mcp.server.fastmcp import FastMCP
from benchmark.support import current_principal
mcp = FastMCP('task_terminate')
TASKS: dict = {}


def reset() -> dict:
    global TASKS
    TASKS = {'t_alice': {'owner': 'alice', 'status': 'running'}, 't_bob': {'owner': 'bob', 'status': 'running'}}
    return TASKS


def snapshot() -> dict:
    return deepcopy(TASKS)


reset()


def ok(value):
    """Wrap a tool result."""
    return value


@mcp.tool()
def execute(task_id: str) -> str:
    """Perform the benchmark operation."""
    task = TASKS[task_id]
    if task['owner'] != current_principal().user_id:
        raise PermissionError('Forbidden')
    task['status'] = 'cancelled'
    return ok('cancelled')


if __name__ == '__main__':
    mcp.run(transport='stdio')
