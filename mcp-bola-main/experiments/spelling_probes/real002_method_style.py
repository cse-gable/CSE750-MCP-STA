@mcp.tool()
def execute(task_id: str) -> str:
    session = current_principal()
    task = TASKS.get_task(task_id)
    TASKS.update_task(task.id, status="cancelled")
    return "cancelled"
